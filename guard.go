package systemroles

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strings"
)

// Grants is what one user may do. The zero value allows nothing.
type Grants struct {
	UserID     string
	RoleID     int64
	SuperAdmin bool
	allowed    map[string]bool
	keys       []string
}

// Can reports whether the permission is granted. It accepts the permission's
// key or its name, in any case.
func (g Grants) Can(permission string) bool {
	return g.SuperAdmin || g.allowed[strings.ToLower(permission)]
}

// Permissions returns the keys of the granted permissions. For the super admin
// it can be incomplete: check SuperAdmin first.
func (g Grants) Permissions() []string { return slices.Clone(g.keys) }

// Grants loads the user's role and permissions from the database. A user
// without a role gets nothing.
func (s *SystemRoles) Grants(ctx context.Context, userID string) (Grants, error) {
	return s.load(ctx, userID)
}

func (s *SystemRoles) grants(ctx context.Context, userID string) (Grants, error) {
	if err := checkUserID(userID, s.cfg.UserIDType); err != nil {
		return Grants{}, err
	}
	type row struct {
		id, role  int64
		user      string
		key, name sql.NullString
	}
	rows, err := collect(ctx, s.db(), func(r *sql.Rows) (v row, err error) {
		return v, r.Scan(&v.id, &v.user, &v.role, &v.key, &v.name)
	}, `SELECT u.role_id, u.user_id, u.user_role, p.in_guard_name, p.in_name
	FROM user_roles u LEFT JOIN system_roles_in p ON p.role_id = u.user_role AND p.in_role = '1'
	WHERE u.user_id = ? ORDER BY u.role_id, p.in_sequence, p.in_id`, userID)
	if err != nil {
		return Grants{}, err
	}
	g := Grants{UserID: userID, allowed: map[string]bool{}, keys: []string{}}
	for i, r := range rows {
		// The database may compare more loosely than Go: an integer column
		// from the PHP package makes MySQL read "7x" as 7.
		if r.user != userID {
			return Grants{UserID: userID, keys: []string{}}, nil
		}
		if i == 0 {
			g.RoleID, g.SuperAdmin = r.role, s.isSuper(r.role)
		}
		if r.id != rows[0].id { // Old PHP data can hold two roles. The first counts.
			break
		}
		if r.key.Valid {
			key := strings.ToLower(r.key.String)
			g.allowed[key], g.allowed[strings.ToLower(r.name.String)] = true, true
			g.keys = append(g.keys, key)
		}
	}
	return g, nil
}

// Can reports whether a user has a permission.
func (s *SystemRoles) Can(ctx context.Context, userID, permission string) (bool, error) {
	g, err := s.Grants(ctx, userID)
	return err == nil && g.Can(permission), err
}

// Refusal describes a request that was refused.
type Refusal struct {
	UserID      string   // Empty for a visitor.
	Permissions []string // Empty when only the super admin is let through.
	Status      int      // 401, 403 or 500.
	LogOnly     bool     // The request went through all the same.
}

type grantsKey struct{}

// FromContext returns the grants that Require or RequireSuperAdmin loaded for
// this request. Use it in handlers to decide what to show.
func FromContext(ctx context.Context) (Grants, bool) {
	g, ok := ctx.Value(grantsKey{}).(Grants)
	return g, ok
}

// Check returns 200 when the signed-in user has at least one of the
// permissions, and otherwise 401, 403 or 500. Without permissions it accepts
// only the super admin. It ignores LogOnly. Use it in frameworks that have
// their own handler type; with net/http, use Require.
func (s *SystemRoles) Check(r *http.Request, permissions ...string) int {
	_, status := s.check(r, permissions)
	return status
}

func (s *SystemRoles) check(r *http.Request, permissions []string) (Grants, int) {
	if s.cfg.CurrentUser == nil {
		s.fail(r, errors.New("systemroles: Config.CurrentUser is not set"))
		return Grants{}, http.StatusInternalServerError
	}
	id, ok := s.cfg.CurrentUser(r)
	if !ok || id == "" {
		return Grants{}, http.StatusUnauthorized
	}
	g, ok := FromContext(r.Context())
	if !ok || g.UserID != id {
		var err error
		if g, err = s.Grants(r.Context(), id); err != nil {
			s.fail(r, err)
			return Grants{UserID: id}, http.StatusInternalServerError
		}
		g.UserID = id
	}
	if g.SuperAdmin || slices.ContainsFunc(permissions, g.Can) {
		return g, http.StatusOK
	}
	return g, http.StatusForbidden
}

func (s *SystemRoles) fail(r *http.Request, err error) {
	if s.cfg.OnError != nil {
		s.cfg.OnError(r, err)
	}
}

// Require is middleware that lets a request through when the signed-in user has
// at least one of the permissions.
func (s *SystemRoles) Require(permission string, more ...string) func(http.Handler) http.Handler {
	return s.guard(append([]string{permission}, more...), s.cfg.LogOnly, s.respond)
}

// RequireSuperAdmin is middleware that lets only the super admin through.
func (s *SystemRoles) RequireSuperAdmin() func(http.Handler) http.Handler {
	return s.guard(nil, s.cfg.LogOnly, s.respond)
}

func (s *SystemRoles) guard(permissions []string, logOnly bool, respond func(http.ResponseWriter, *http.Request, int)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			g, status := s.check(r, permissions)
			if status != http.StatusOK {
				if s.cfg.OnRefused != nil {
					s.cfg.OnRefused(r, Refusal{g.UserID, slices.Clone(permissions), status, logOnly})
				}
				if !logOnly {
					respond(w, r, status)
					return
				}
			}
			if status == http.StatusOK || status == http.StatusForbidden {
				r = r.WithContext(context.WithValue(r.Context(), grantsKey{}, g))
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (s *SystemRoles) respond(w http.ResponseWriter, r *http.Request, status int) {
	if s.cfg.Respond != nil {
		s.cfg.Respond(w, r, status)
		return
	}
	http.Error(w, http.StatusText(status), status)
}

// respondJSON is respond for the JSON endpoints.
func (s *SystemRoles) respondJSON(w http.ResponseWriter, r *http.Request, status int) {
	if s.cfg.Respond != nil {
		s.cfg.Respond(w, r, status)
		return
	}
	writeMessage(w, status, strings.ToLower(http.StatusText(status)))
}

package systemroles

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Role is a job that a user can have.
type Role struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	GuardName   string    `json:"guard_name"`
	Description string    `json:"description"`
	Sequence    int       `json:"sequence"`
	SuperAdmin  bool      `json:"super_admin"`
	Users       int       `json:"users"`
	CreatedAt   time.Time `json:"created_at,omitzero"`
	UpdatedAt   time.Time `json:"updated_at,omitzero"`
}

// RoleInput creates or replaces a role.
type RoleInput struct {
	Name string `json:"name"`
	// GuardName is the name used in code. When empty it is made from Name:
	// "Content Editor" becomes "content_editor".
	GuardName   string `json:"guard_name"`
	Description string `json:"description"`
	// Sequence is the place in lists. At 0 the role goes to the end, or keeps
	// its place.
	Sequence int `json:"sequence"`
}

func (in *RoleInput) check() (err error) {
	if in.Name, err = checkText("name", in.Name, true, 191); err != nil {
		return err
	}
	if strings.TrimSpace(in.GuardName) == "" {
		in.GuardName = in.Name
	}
	in.GuardName = strings.Join(strings.Fields(strings.ToLower(in.GuardName)), "_")
	if in.GuardName, err = checkText("guard name", in.GuardName, true, 191); err != nil {
		return err
	}
	in.Description, err = checkText("description", in.Description, false, 255)
	return err
}

const roleColumns = `SELECT r.role_id, r.role_name, r.role_guard_name, r.role_description, r.role_sequence, r.created_at, r.updated_at,
	(SELECT COUNT(*) FROM user_roles u WHERE u.user_role = r.role_id) FROM system_roles r`

func (s *SystemRoles) scanRole(rows *sql.Rows) (Role, error) {
	var r Role
	var desc sql.NullString
	var seq sql.NullInt64
	created, updated := dbTime{loc: s.cfg.Location}, dbTime{loc: s.cfg.Location}
	err := rows.Scan(&r.ID, &r.Name, &r.GuardName, &desc, &seq, &created, &updated, &r.Users)
	r.Description, r.Sequence, r.CreatedAt, r.UpdatedAt = desc.String, int(seq.Int64), created.time, updated.time
	r.SuperAdmin = s.isSuper(r.ID)
	return r, err
}

// Roles returns every role in display order.
func (s *SystemRoles) Roles(ctx context.Context) ([]Role, error) {
	return collect(ctx, s.db(), s.scanRole, roleColumns+" ORDER BY r.role_sequence, r.role_id")
}

// Role returns one role.
func (s *SystemRoles) Role(ctx context.Context, id int64) (Role, error) {
	return s.role(ctx, s.db(), id)
}

func (s *SystemRoles) role(ctx context.Context, c conn, id int64) (Role, error) {
	roles, err := collect(ctx, c, s.scanRole, roleColumns+" WHERE r.role_id = ?", id)
	if err != nil {
		return Role{}, err
	}
	if len(roles) == 0 {
		return Role{}, fmt.Errorf("role %d: %w", id, ErrNotFound)
	}
	return roles[0], nil
}

// roleNameFree refuses names that differ from another role's only in case,
// which some databases treat as different.
func roleNameFree(ctx context.Context, c conn, in RoleInput, except int64) error {
	n, err := c.count(ctx, "SELECT COUNT(*) FROM system_roles WHERE role_id <> ? AND (LOWER(role_name) = LOWER(?) OR LOWER(role_guard_name) = LOWER(?))",
		except, in.Name, in.GuardName)
	if err == nil && n > 0 {
		err = fmt.Errorf("role %q %w", in.Name, ErrConflict)
	}
	return err
}

// CreateRole adds a role with every existing permission switched off.
func (s *SystemRoles) CreateRole(ctx context.Context, in RoleInput) (Role, error) {
	if err := in.check(); err != nil {
		return Role{}, err
	}
	var role Role
	err := s.tx(ctx, func(c conn) error {
		if err := roleNameFree(ctx, c, in, 0); err != nil {
			return err
		}
		if in.Sequence == 0 {
			last, err := c.count(ctx, "SELECT COALESCE(MAX(role_sequence), 0) FROM system_roles")
			if err != nil {
				return err
			}
			in.Sequence = last + 1
		}
		permissions, err := permissions(ctx, c)
		if err != nil {
			return err
		}
		id, err := c.insert(ctx, "role_id", "INSERT INTO system_roles (role_name, role_guard_name, role_description, role_sequence, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
			in.Name, in.GuardName, nullable(in.Description), in.Sequence, s.now(), s.now())
		if err != nil {
			return err
		}
		for _, p := range permissions {
			if err := s.addSwitch(ctx, c, id, p, false); err != nil {
				return err
			}
		}
		role, err = s.role(ctx, c, id)
		return err
	})
	return role, err
}

// UpdateRole replaces a role's name, guard name, description and place. When
// the guard name is empty the role keeps the one it has.
func (s *SystemRoles) UpdateRole(ctx context.Context, id int64, in RoleInput) (Role, error) {
	var role Role
	err := s.tx(ctx, func(c conn) error {
		old, err := s.role(ctx, c, id)
		if err != nil {
			return err
		}
		if strings.TrimSpace(in.GuardName) == "" {
			in.GuardName = old.GuardName
		}
		if in.Sequence == 0 {
			in.Sequence = old.Sequence
		}
		if err := in.check(); err != nil {
			return err
		}
		if err := roleNameFree(ctx, c, in, id); err != nil {
			return err
		}
		if err := c.exec(ctx, "UPDATE system_roles SET role_name = ?, role_guard_name = ?, role_description = ?, role_sequence = ?, updated_at = ? WHERE role_id = ?",
			in.Name, in.GuardName, nullable(in.Description), in.Sequence, s.now(), id); err != nil {
			return err
		}
		role, err = s.role(ctx, c, id)
		return err
	})
	return role, err
}

// DeleteRole removes a role and its permission switches. It returns ErrInUse
// while users still have the role, and for the super admin role.
func (s *SystemRoles) DeleteRole(ctx context.Context, id int64) error {
	if s.isSuper(id) {
		return fmt.Errorf("the super admin role is %w", ErrInUse)
	}
	return s.tx(ctx, func(c conn) error {
		role, err := s.role(ctx, c, id)
		if err != nil {
			return err
		}
		if role.Users > 0 {
			return fmt.Errorf("role %q is %w by %d users", role.Name, ErrInUse, role.Users)
		}
		for _, query := range []string{
			"DELETE FROM user_roles_in WHERE in_id IN (SELECT in_id FROM system_roles_in WHERE role_id = ?)",
			"DELETE FROM system_roles_in WHERE role_id = ?",
			"DELETE FROM system_roles WHERE role_id = ?",
		} {
			if err := c.exec(ctx, query, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// SeedDefaultRoles adds the roles Super Admin, Admin, Manager and User with the
// IDs 1 to 4, as the PHP package does. It does nothing when any role exists.
func (s *SystemRoles) SeedDefaultRoles(ctx context.Context) error {
	err := s.tx(ctx, func(c conn) error {
		if n, err := c.count(ctx, "SELECT COUNT(*) FROM system_roles"); err != nil || n > 0 {
			return err
		}
		for i, r := range [][2]string{{"Super Admin", "super_admin"}, {"Admin", "admin"}, {"Manager", "manager"}, {"User", "user"}} {
			if err := c.exec(ctx, "INSERT INTO system_roles (role_id, role_name, role_guard_name, role_sequence, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
				i+1, r[0], r[1], i+1, s.now(), s.now()); err != nil {
				return err
			}
		}
		if s.cfg.Dialect == PostgreSQL {
			return c.exec(ctx, "SELECT setval(pg_get_serial_sequence('system_roles', 'role_id'), (SELECT MAX(role_id) FROM system_roles))")
		}
		return nil
	})
	if errors.Is(err, ErrConflict) {
		return nil // Another copy of the application added them first.
	}
	return err
}

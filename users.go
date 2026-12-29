package systemroles

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"time"
)

// ErrLastSuperAdmin means the change would leave nobody who can manage roles.
var ErrLastSuperAdmin = fmt.Errorf("the only super admin is %w", ErrInUse)

// Assignment is the role of one user, or one line of a user's history.
type Assignment struct {
	UserID string `json:"user_id"`
	// RoleID is 0 in the history when the role was taken away.
	RoleID   int64  `json:"role_id"`
	RoleName string `json:"role_name"`
	// AssignedBy is the user who made the change. It can be empty.
	AssignedBy string    `json:"assigned_by"`
	At         time.Time `json:"at,omitzero"`
}

func (s *SystemRoles) scanAssignment(rows *sql.Rows) (Assignment, error) {
	var a Assignment
	var user, name, by sql.NullString
	var role sql.NullInt64
	at := dbTime{loc: s.cfg.Location}
	err := rows.Scan(&user, &role, &name, &by, &at)
	a.UserID, a.RoleID, a.RoleName, a.AssignedBy, a.At = user.String, role.Int64, name.String, by.String, at.time
	return a, err
}

const assignmentColumns = `SELECT u.user_id, u.user_role, r.role_name, u.role_admin, u.updated_at
	FROM user_roles u JOIN system_roles r ON r.role_id = u.user_role`

// UserRole returns the user's role, or ErrNotFound when the user has none.
func (s *SystemRoles) UserRole(ctx context.Context, userID string) (Assignment, error) {
	if err := checkUserID(userID, s.cfg.UserIDType); err != nil {
		return Assignment{}, err
	}
	found, err := collect(ctx, s.db(), s.scanAssignment, assignmentColumns+" WHERE u.user_id = ? ORDER BY u.role_id LIMIT 1", userID)
	if err != nil {
		return Assignment{}, err
	}
	if len(found) == 0 {
		return Assignment{}, fmt.Errorf("role of user %q: %w", userID, ErrNotFound)
	}
	return found[0], nil
}

// Users lists users who have a role, newest assignment first. A roleID of 0
// means any role. The limit is at most 500.
func (s *SystemRoles) Users(ctx context.Context, roleID int64, limit, offset int) ([]Assignment, error) {
	where, args := "", []any{}
	if roleID != 0 {
		where, args = " WHERE u.user_role = ?", append(args, roleID)
	}
	args = append(args, pageSize(limit), max(offset, 0))
	return collect(ctx, s.db(), s.scanAssignment, assignmentColumns+where+" ORDER BY u.role_id DESC LIMIT ? OFFSET ?", args...)
}

func pageSize(limit int) int {
	if limit <= 0 {
		return 50
	}
	return min(limit, 500)
}

// History returns the changes to a user's role, newest first.
func (s *SystemRoles) History(ctx context.Context, userID string, limit, offset int) ([]Assignment, error) {
	if err := checkUserID(userID, s.cfg.UserIDType); err != nil {
		return nil, err
	}
	return collect(ctx, s.db(), s.scanAssignment, `SELECT h.user_id, h.user_role, r.role_name, h.role_admin, h.created_at
	FROM user_roles_history h LEFT JOIN system_roles r ON r.role_id = h.user_role
	WHERE h.user_id = ? ORDER BY h.history_id DESC LIMIT ? OFFSET ?`, userID, pageSize(limit), max(offset, 0))
}

// AssignRole gives a user a role in place of the one they had, and records the
// change. The assignedBy user can be empty, for example at start-up.
//
// It does not check that the user exists, because the package does not know
// the application's users table.
func (s *SystemRoles) AssignRole(ctx context.Context, userID string, roleID int64, assignedBy string) error {
	if err := s.checkUsers(userID, assignedBy); err != nil {
		return err
	}
	return s.tx(ctx, func(c conn) error {
		if err := s.keepSuperAdmin(ctx, c, userID, roleID); err != nil {
			return err
		}
		if _, err := s.role(ctx, c, roleID); err != nil {
			return err
		}
		upsert := "ON CONFLICT (user_id) DO UPDATE SET user_role = excluded.user_role, role_admin = excluded.role_admin, updated_at = excluded.updated_at"
		if s.cfg.Dialect == MySQL {
			upsert = "ON DUPLICATE KEY UPDATE user_role = VALUES(user_role), role_admin = VALUES(role_admin), updated_at = VALUES(updated_at)"
		}
		now := s.now()
		if err := c.exec(ctx, "INSERT INTO user_roles (user_id, user_role, role_admin, role_type, created_at, updated_at) VALUES (?, ?, ?, 'system', ?, ?) "+upsert,
			userID, roleID, nullable(assignedBy), now, now); err != nil {
			return err
		}
		if err := s.record(ctx, c, userID, roleID, assignedBy); err != nil {
			return err
		}
		// user_roles_in is a copy made at this moment, kept for the PHP
		// package's sake. Checks never read it.
		if err := c.exec(ctx, "DELETE FROM user_roles_in WHERE user_id = ?", userID); err != nil {
			return err
		}
		return c.exec(ctx, `INSERT INTO user_roles_in (user_id, in_id, in_role, created_at, updated_at)
	SELECT u.user_id, p.in_id, CASE WHEN p.in_role = '1' THEN 1 ELSE 0 END, u.updated_at, u.updated_at
	FROM user_roles u JOIN system_roles_in p ON p.role_id = u.user_role WHERE u.user_id = ?`, userID)
	})
}

// RemoveRole takes a user's role away and records it. Call it before deleting
// a user. It does nothing when the user has no role.
func (s *SystemRoles) RemoveRole(ctx context.Context, userID, removedBy string) error {
	if err := s.checkUsers(userID, removedBy); err != nil {
		return err
	}
	return s.tx(ctx, func(c conn) error {
		if err := s.keepSuperAdmin(ctx, c, userID, 0); err != nil {
			return err
		}
		n, err := c.count(ctx, "SELECT COUNT(*) FROM user_roles WHERE user_id = ?", userID)
		if err != nil || n == 0 {
			return err
		}
		if err := s.record(ctx, c, userID, 0, removedBy); err != nil {
			return err
		}
		if err := c.exec(ctx, "DELETE FROM user_roles_in WHERE user_id = ?", userID); err != nil {
			return err
		}
		return c.exec(ctx, "DELETE FROM user_roles WHERE user_id = ?", userID)
	})
}

func (s *SystemRoles) checkUsers(userID, by string) error {
	if err := checkUserID(userID, s.cfg.UserIDType); err != nil {
		return err
	}
	if by == "" {
		return nil
	}
	return checkUserID(by, s.cfg.UserIDType)
}

func (s *SystemRoles) record(ctx context.Context, c conn, userID string, roleID int64, by string) error {
	var row int64
	if err := c.row(ctx, "SELECT role_id FROM user_roles WHERE user_id = ?", userID).Scan(&row); err != nil {
		return err
	}
	var role any
	if roleID != 0 {
		role = roleID
	}
	return c.exec(ctx, "INSERT INTO user_roles_history (role_id, user_id, user_role, role_admin, role_type, created_at, updated_at) VALUES (?, ?, ?, ?, 'system', ?, ?)",
		row, userID, role, nullable(by), s.now(), s.now())
}

// keepSuperAdmin locks the super admins, so that two of them cannot remove each
// other at the same moment.
func (s *SystemRoles) keepSuperAdmin(ctx context.Context, c conn, userID string, newRole int64) error {
	if s.cfg.SuperAdminRoleID == 0 {
		return nil
	}
	admins, err := collect(ctx, c, func(r *sql.Rows) (id string, err error) { return id, r.Scan(&id) },
		"SELECT user_id FROM user_roles WHERE user_role = ? ORDER BY role_id"+c.forUpdate(), s.cfg.SuperAdminRoleID)
	if err != nil {
		return err
	}
	if !s.isSuper(newRole) && len(admins) == 1 && slices.Contains(admins, userID) {
		return ErrLastSuperAdmin
	}
	return nil
}

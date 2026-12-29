package systemroles

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Permission is a named right.
type Permission struct {
	// Key is the name used in code, such as "course.update". It is lower case.
	Key string `json:"key"`
	// Name is the name shown to people.
	Name     string `json:"name"`
	Sequence int    `json:"sequence"`
	// Roles lists the IDs of the roles that have the permission. The super
	// admin role has every permission and is only listed when its switch is on.
	Roles []int64 `json:"roles"`

	rows map[int64]int64 // role ID to in_id
}

// PermissionInput creates or replaces a permission.
type PermissionInput struct {
	Key string `json:"key"`
	// Name is the same as Key when empty.
	Name string `json:"name"`
	// Sequence is the place in lists. At 0 the permission goes to the end, or
	// keeps its place.
	Sequence int `json:"sequence"`
}

func (in *PermissionInput) check() (err error) {
	if in.Key, err = checkText("key", strings.ToLower(in.Key), true, 191); err != nil {
		return err
	}
	if strings.TrimSpace(in.Name) == "" {
		in.Name = in.Key
	}
	in.Name, err = checkText("name", in.Name, true, 191)
	return err
}

// permissions groups the rows of system_roles_in, which has one row for each
// role and permission. There is no separate list of permissions.
func permissions(ctx context.Context, c conn) ([]Permission, error) {
	type row struct {
		id, role         int64
		key, name, state string
		seq              sql.NullInt64
	}
	rows, err := collect(ctx, c, func(r *sql.Rows) (v row, err error) {
		return v, r.Scan(&v.id, &v.role, &v.key, &v.name, &v.state, &v.seq)
	}, "SELECT in_id, role_id, in_guard_name, in_name, in_role, in_sequence FROM system_roles_in ORDER BY in_sequence, in_id")
	if err != nil {
		return nil, err
	}
	out := []Permission{}
	place := map[string]int{}
	for _, r := range rows {
		key := strings.ToLower(r.key)
		i, ok := place[key]
		if !ok {
			i = len(out)
			place[key] = i
			out = append(out, Permission{Key: key, Name: r.name, Sequence: int(r.seq.Int64), Roles: []int64{}, rows: map[int64]int64{}})
		}
		out[i].rows[r.role] = r.id
		if r.state == "1" { // Only 1 grants access. 0 and 2 do not.
			out[i].Roles = append(out[i].Roles, r.role)
		}
	}
	return out, nil
}

// Permissions returns every permission and the roles that have it.
func (s *SystemRoles) Permissions(ctx context.Context) ([]Permission, error) {
	return permissions(ctx, s.db())
}

func findPermission(all []Permission, key string) (Permission, error) {
	key = strings.ToLower(strings.TrimSpace(key))
	i := slices.IndexFunc(all, func(p Permission) bool { return p.Key == key })
	if i < 0 {
		return Permission{}, fmt.Errorf("permission %q: %w", key, ErrNotFound)
	}
	return all[i], nil
}

// permissionFree refuses a key or name that another permission uses as either,
// because a check accepts both.
func permissionFree(all []Permission, in PermissionInput, except string) error {
	for _, p := range all {
		if p.Key == except {
			continue
		}
		for _, v := range []string{in.Key, in.Name} {
			if strings.EqualFold(v, p.Key) || strings.EqualFold(v, p.Name) {
				return fmt.Errorf("permission %q %w", v, ErrConflict)
			}
		}
	}
	return nil
}

func (s *SystemRoles) addSwitch(ctx context.Context, c conn, roleID int64, p Permission, on bool) error {
	return c.exec(ctx, "INSERT INTO system_roles_in (role_id, in_name, in_guard_name, in_role, in_sequence, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
		roleID, p.Name, p.Key, onOff(on), p.Sequence, s.now(), s.now())
}

func onOff(on bool) string {
	if on {
		return "1"
	}
	return "0"
}

// AddPermission adds a permission, switched off for every role. At least one
// role must exist.
func (s *SystemRoles) AddPermission(ctx context.Context, in PermissionInput) (Permission, error) {
	if err := in.check(); err != nil {
		return Permission{}, err
	}
	var added Permission
	err := s.tx(ctx, func(c conn) error {
		all, err := permissions(ctx, c)
		if err != nil {
			return err
		}
		if err := permissionFree(all, in, ""); err != nil {
			return err
		}
		if in.Sequence == 0 {
			for _, p := range all {
				in.Sequence = max(in.Sequence, p.Sequence)
			}
			in.Sequence++
		}
		added = Permission{Key: in.Key, Name: in.Name, Sequence: in.Sequence, Roles: []int64{}}
		roles, err := collect(ctx, c, s.scanRole, roleColumns+" ORDER BY r.role_id")
		if err != nil {
			return err
		}
		if len(roles) == 0 {
			return fmt.Errorf("%w: add a role before adding permissions", ErrInvalid)
		}
		for _, r := range roles {
			if err := s.addSwitch(ctx, c, r.ID, added, false); err != nil {
				return err
			}
		}
		return nil
	})
	return added, err
}

// EnsurePermissions adds the permissions that do not exist yet, switched off.
// Call it at start-up with every permission that the application checks.
func (s *SystemRoles) EnsurePermissions(ctx context.Context, keys ...string) error {
	all, err := s.Permissions(ctx)
	if err != nil {
		return err
	}
	for _, key := range keys {
		if _, err := findPermission(all, key); err == nil {
			continue
		}
		if _, err := s.AddPermission(ctx, PermissionInput{Key: key}); err != nil && !errors.Is(err, ErrConflict) {
			return err
		}
	}
	return nil
}

// UpdatePermission renames or moves a permission for all roles at once.
func (s *SystemRoles) UpdatePermission(ctx context.Context, key string, in PermissionInput) (Permission, error) {
	var p Permission
	err := s.tx(ctx, func(c conn) error {
		all, err := permissions(ctx, c)
		if err != nil {
			return err
		}
		if p, err = findPermission(all, key); err != nil {
			return err
		}
		old := p.Key
		if strings.TrimSpace(in.Key) == "" {
			in.Key = p.Key
		}
		if strings.TrimSpace(in.Name) == "" {
			in.Name = p.Name
		}
		if in.Sequence == 0 {
			in.Sequence = p.Sequence
		}
		if err := in.check(); err != nil {
			return err
		}
		if err := permissionFree(all, in, old); err != nil {
			return err
		}
		p.Key, p.Name, p.Sequence = in.Key, in.Name, in.Sequence
		for _, id := range slices.Sorted(maps.Values(p.rows)) {
			if err := c.exec(ctx, "UPDATE system_roles_in SET in_name = ?, in_guard_name = ?, in_sequence = ?, updated_at = ? WHERE in_id = ?",
				p.Name, p.Key, p.Sequence, s.now(), id); err != nil {
				return err
			}
		}
		return nil
	})
	return p, err
}

// DeletePermission removes a permission from every role. Remove the checks for
// it from your code first: a check for a missing permission refuses everyone
// except the super admin.
func (s *SystemRoles) DeletePermission(ctx context.Context, key string) error {
	return s.tx(ctx, func(c conn) error {
		all, err := permissions(ctx, c)
		if err != nil {
			return err
		}
		p, err := findPermission(all, key)
		if err != nil {
			return err
		}
		for _, id := range slices.Sorted(maps.Values(p.rows)) {
			if err := c.exec(ctx, "DELETE FROM user_roles_in WHERE in_id = ?", id); err != nil {
				return err
			}
			if err := c.exec(ctx, "DELETE FROM system_roles_in WHERE in_id = ?", id); err != nil {
				return err
			}
		}
		return nil
	})
}

// RolePermissions returns the switch of every permission for one role. A
// permission without a row for the role is off.
func (s *SystemRoles) RolePermissions(ctx context.Context, roleID int64) (map[string]bool, error) {
	if _, err := s.Role(ctx, roleID); err != nil {
		return nil, err
	}
	all, err := s.Permissions(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(all))
	for _, p := range all {
		out[p.Key] = slices.Contains(p.Roles, roleID)
	}
	return out, nil
}

// SetRolePermissions switches the named permissions on or off for one role and
// leaves the others alone. It changes all of them or, on an error, none.
func (s *SystemRoles) SetRolePermissions(ctx context.Context, roleID int64, switches map[string]bool) error {
	return s.tx(ctx, func(c conn) error {
		if _, err := s.role(ctx, c, roleID); err != nil {
			return err
		}
		all, err := permissions(ctx, c)
		if err != nil {
			return err
		}
		for _, key := range slices.Sorted(maps.Keys(switches)) {
			p, err := findPermission(all, key)
			if err != nil {
				return err
			}
			if id, ok := p.rows[roleID]; ok {
				err = c.exec(ctx, "UPDATE system_roles_in SET in_role = ?, updated_at = ? WHERE in_id = ?", onOff(switches[key]), s.now(), id)
			} else {
				err = s.addSwitch(ctx, c, roleID, p, switches[key])
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
}

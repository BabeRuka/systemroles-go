// Package systemroles adds roles and permissions to any Go application.
//
// It uses only the standard library: net/http for middleware and
// database/sql for storage, on MySQL, MariaDB, PostgreSQL or SQLite. The
// application signs people in, with OAuth or anything else. This package
// decides what they may do.
//
// Every user has at most one role. Every role has its own switch for each
// permission, and only a switch that is on gives access.
package systemroles

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// Config connects the package to an application. DB and Dialect are required.
type Config struct {
	DB      *sql.DB
	Dialect Dialect

	// SuperAdminRoleID is the system_roles.role_id that has every right and may
	// use AdminHandler. At 0, the default, no role is super admin.
	SuperAdminRoleID int64

	// UserIDType is used when Migrate creates tables. The default is text.
	UserIDType UserIDType

	// Location is the time zone of the dates in the database. The default is
	// UTC. Pass another one only to match existing data.
	Location *time.Location

	// CurrentUser returns the ID of the signed-in user, or false for a visitor.
	// It is required for the middleware and the handlers.
	CurrentUser func(*http.Request) (id string, ok bool)

	// LogOnly lets every request through Require and RequireSuperAdmin, and
	// only reports to OnRefused. Use it to try the checks on a live
	// application. AdminHandler is always protected.
	LogOnly bool

	// OnRefused is told about every request that was refused, or would have
	// been refused with LogOnly.
	OnRefused func(*http.Request, Refusal)

	// Respond writes the response to a refused request. The default is a plain
	// text message. The status is 401, 403 or 500.
	Respond func(w http.ResponseWriter, r *http.Request, status int)

	// OnError is told about internal errors. Clients never see the details.
	OnError func(*http.Request, error)

	// TrustedOrigins lists other websites, such as "https://admin.example.com",
	// whose pages may call AdminHandler from a browser.
	TrustedOrigins []string
}

// SystemRoles manages and checks roles and permissions. It is safe for
// concurrent use.
type SystemRoles struct {
	cfg  Config
	load func(ctx context.Context, userID string) (Grants, error)
}

// New checks the configuration. It does not touch the database.
func New(cfg Config) (*SystemRoles, error) {
	switch {
	case cfg.DB == nil:
		return nil, errors.New("systemroles: Config.DB is required")
	case cfg.Dialect < MySQL || cfg.Dialect > SQLite:
		return nil, errors.New("systemroles: Config.Dialect must be MySQL, PostgreSQL or SQLite")
	case cfg.SuperAdminRoleID < 0:
		return nil, errors.New("systemroles: Config.SuperAdminRoleID cannot be negative")
	}
	if cfg.Location == nil {
		cfg.Location = time.UTC
	}
	for _, o := range cfg.TrustedOrigins {
		if err := http.NewCrossOriginProtection().AddTrustedOrigin(o); err != nil {
			return nil, fmt.Errorf("systemroles: Config.TrustedOrigins: %w", err)
		}
	}
	s := &SystemRoles{cfg: cfg}
	s.load = s.grants
	return s, nil
}

func (s *SystemRoles) db() conn { return conn{s.cfg.DB, s.cfg.Dialect} }

func (s *SystemRoles) tx(ctx context.Context, fn func(conn) error) error {
	return inTx(ctx, s.cfg.DB, s.cfg.Dialect, fn)
}

func (s *SystemRoles) now() string { return time.Now().In(s.cfg.Location).Format(timeLayout) }

func (s *SystemRoles) isSuper(roleID int64) bool {
	return roleID > 0 && roleID == s.cfg.SuperAdminRoleID
}

// schema uses the table and column names of the PHP package, so a Laravel
// application can move to Go without converting its data. The names are odd in
// places: user_roles.role_id is the row's own key and user_roles.user_role is
// the role.
var schema = []step{
	{sql: `CREATE TABLE IF NOT EXISTS system_roles (
	role_id {pk},
	role_name VARCHAR(191) NOT NULL UNIQUE,
	role_guard_name VARCHAR(191) NOT NULL UNIQUE,
	role_description VARCHAR(255) NULL,
	role_lang_name VARCHAR(10) NOT NULL DEFAULT 'eng',
	role_role_class VARCHAR(50) NULL DEFAULT 'RolesController',
	role_sequence INTEGER NULL,
	created_at {time} NULL,
	updated_at {time} NULL
) {end}`},
	{sql: `CREATE TABLE IF NOT EXISTS system_roles_in (
	in_id {pk},
	role_id {ref} NOT NULL,
	in_name VARCHAR(191) NOT NULL,
	in_role CHAR(1) NOT NULL DEFAULT '0' CHECK (in_role IN ('0', '1', '2')),
	in_guard_name VARCHAR(191) NOT NULL,
	in_sequence INTEGER NULL,
	created_at {time} NULL,
	updated_at {time} NULL,
	UNIQUE (in_name, role_id),
	UNIQUE (in_guard_name, role_id),
	FOREIGN KEY (role_id) REFERENCES system_roles (role_id)
) {end}`},
	{sql: `CREATE TABLE IF NOT EXISTS user_roles (
	role_id {pk},
	user_id {user} NOT NULL,
	user_role {ref} NOT NULL,
	role_admin {user} NULL,
	role_type VARCHAR(255) NULL,
	created_at {time} NULL,
	updated_at {time} NULL,
	FOREIGN KEY (user_role) REFERENCES system_roles (role_id)
) {end}`},
	{sql: `CREATE TABLE IF NOT EXISTS user_roles_history (
	history_id {pk},
	role_id {ref} NULL,
	user_id {user} NULL,
	user_role {ref} NULL,
	role_admin {user} NULL,
	role_type VARCHAR(255) NULL,
	created_at {time} NULL,
	updated_at {time} NULL
) {end}`},
	{sql: `CREATE TABLE IF NOT EXISTS user_roles_in (
	perm_id {pk},
	user_id {user} NOT NULL,
	in_id {ref} NOT NULL,
	in_role INTEGER NULL,
	created_at {time} NULL,
	updated_at {time} NULL,
	FOREIGN KEY (in_id) REFERENCES system_roles_in (in_id)
) {end}`},
	{index: &index{"systemroles_user_roles_user", "user_roles", "user_id", true}},
	{index: &index{"systemroles_history_user", "user_roles_history", "user_id", false}},
	{index: &index{"systemroles_user_roles_in_user", "user_roles_in", "user_id", false}},
}

// Migrate creates the tables that do not exist yet and applies later changes.
// Call it every time the application starts. It never touches the
// application's own tables, and it accepts tables made by the PHP package.
func (s *SystemRoles) Migrate(ctx context.Context) error {
	return runSteps(ctx, &s.cfg, "systemroles_migrations", schema)
}

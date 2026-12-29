package integration

import (
	"database/sql"
	"os"
	"testing"

	systemroles "github.com/BabeRuka/systemroles-go"
	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "github.com/lib/pq"
	_ "github.com/mattn/go-sqlite3"
)

// eachDatabase runs a test on SQLite and on every server that is set in the
// environment. The named databases are emptied first, so never use real ones.
func eachDatabase(t *testing.T, test func(t *testing.T, db *sql.DB, d systemroles.Dialect)) {
	for _, s := range []struct {
		name, driver, dsn string
		dialect           systemroles.Dialect
	}{
		{"SQLite", "sqlite3", "file::memory:?_foreign_keys=on", systemroles.SQLite},
		{"MySQL", "mysql", os.Getenv("MYSQL_TEST_DSN"), systemroles.MySQL},
		{"MariaDB", "mysql", os.Getenv("MARIADB_TEST_DSN"), systemroles.MySQL},
		{"PostgreSQL/pq", "postgres", os.Getenv("POSTGRES_TEST_DSN"), systemroles.PostgreSQL},
		{"PostgreSQL/pgx", "pgx", os.Getenv("POSTGRES_TEST_DSN"), systemroles.PostgreSQL},
	} {
		t.Run(s.name, func(t *testing.T) {
			if s.dsn == "" {
				t.Skip("no test server is set")
			}
			db, err := sql.Open(s.driver, s.dsn)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { db.Close() })
			if s.dialect == systemroles.SQLite {
				db.SetMaxOpenConns(1) // Each connection would get its own memory.
			}
			for _, table := range []string{"user_roles_in", "user_roles_history", "user_roles", "system_roles_in", "system_roles", "systemroles_migrations"} {
				if _, err := db.Exec("DROP TABLE IF EXISTS " + table); err != nil {
					t.Fatal(err)
				}
			}
			test(t, db, s.dialect)
		})
	}
}

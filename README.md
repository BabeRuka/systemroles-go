# systemroles-go

Roles and permissions for any Go application. No framework and no dependencies: it uses `net/http` and `database/sql`, so it works with Go's own router, chi, Echo, Gin and others.

- One role per user, with a history of every change
- A switch for each permission and role, off by default
- Middleware for your routes, and JSON endpoints for managing it all
- MySQL, MariaDB, PostgreSQL and SQLite
- User IDs of any kind: numbers, UUIDs or text

Your application signs people in, with OAuth or anything else. This package decides what they may do.

## Install

    go get github.com/BabeRuka/systemroles-go

It needs Go 1.26 or newer. The version is v0, so names can still change.

## Use

```go
package main

import (
	"context"
	"database/sql"
	"log"
	"net/http"
	"os"

	systemroles "github.com/BabeRuka/systemroles-go"
	_ "github.com/go-sql-driver/mysql"
)

func main() {
	ctx := context.Background()
	db, err := sql.Open("mysql", os.Getenv("DATABASE_DSN"))
	if err != nil {
		log.Fatal(err)
	}
	roles, err := systemroles.New(systemroles.Config{
		DB:               db,
		Dialect:          systemroles.MySQL,
		SuperAdminRoleID: 1,
		CurrentUser:      currentUser,
	})
	if err != nil {
		log.Fatal(err)
	}

	// Safe to run at every start.
	if err := roles.Migrate(ctx); err != nil {
		log.Fatal(err)
	}
	if err := roles.SeedDefaultRoles(ctx); err != nil {
		log.Fatal(err)
	}
	if err := roles.EnsurePermissions(ctx, "course.view", "course.update"); err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.Handle("PUT /courses/{course}", roles.Require("course.update")(http.HandlerFunc(updateCourse)))
	mux.Handle("/access/", http.StripPrefix("/access", roles.AdminHandler()))
	log.Fatal(http.ListenAndServe(":8080", mux))
}

// currentUser returns the ID of the signed-in user, from your login package.
func currentUser(r *http.Request) (id string, ok bool) { return "", false }

func updateCourse(w http.ResponseWriter, r *http.Request) {}
```

Make the first super admin once, from code:

```go
err := roles.AssignRole(ctx, "1", 1, "") // User 1 gets role 1.
```

## Test

    go test ./...
    cd integration && go mod tidy && go test ./...

The integration tests always run on SQLite, which needs a C compiler. Set `MYSQL_TEST_DSN`, `MARIADB_TEST_DSN` or `POSTGRES_TEST_DSN` to test a server too. **They empty that database**, so never point them at a real one.

## Licence

MIT

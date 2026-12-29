package integration

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	systemroles "github.com/BabeRuka/systemroles-go"
	"github.com/go-chi/chi/v5"
)

func open(t *testing.T, cfg systemroles.Config) *systemroles.SystemRoles {
	t.Helper()
	cfg.CurrentUser = func(r *http.Request) (string, bool) {
		id := r.Header.Get("X-Test-User")
		return id, id != ""
	}
	cfg.OnError = func(r *http.Request, err error) { t.Errorf("%s %s: %v", r.Method, r.URL, err) }
	sr, err := systemroles.New(cfg)
	must(t, err)
	must(t, sr.Migrate(t.Context()))
	must(t, sr.SeedDefaultRoles(t.Context()))
	return sr
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantErr(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("got error %v, want %v", err, want)
	}
}

func can(t *testing.T, sr *systemroles.SystemRoles, user, permission string) bool {
	t.Helper()
	ok, err := sr.Can(t.Context(), user, permission)
	must(t, err)
	return ok
}

func TestRolesAndPermissions(t *testing.T) {
	eachDatabase(t, func(t *testing.T, db *sql.DB, d systemroles.Dialect) {
		ctx := t.Context()
		zone, err := time.LoadLocation("Africa/Johannesburg")
		must(t, err)
		sr := open(t, systemroles.Config{DB: db, Dialect: d, SuperAdminRoleID: 1, Location: zone})
		must(t, sr.Migrate(ctx)) // Again: nothing to do.
		must(t, sr.SeedDefaultRoles(ctx))

		roles, err := sr.Roles(ctx)
		must(t, err)
		if len(roles) != 4 || roles[0].GuardName != "super_admin" || !roles[0].SuperAdmin || roles[1].SuperAdmin {
			t.Fatalf("roles %+v", roles)
		}
		if age := time.Since(roles[0].CreatedAt); age < -2*time.Second || age > time.Minute {
			t.Errorf("created %v ago: the time zone is wrong", age)
		}

		must(t, sr.EnsurePermissions(ctx, "course.view", "course.update"))
		must(t, sr.EnsurePermissions(ctx, "course.view", "course.update", "course.delete"))

		// A new role gets every permission, switched off.
		editor, err := sr.CreateRole(ctx, systemroles.RoleInput{Name: "Content  Editor"})
		must(t, err)
		if editor.GuardName != "content_editor" || editor.Sequence != 5 || editor.ID <= 4 {
			t.Errorf("role %+v", editor)
		}
		perms, err := sr.RolePermissions(ctx, editor.ID)
		must(t, err)
		if len(perms) != 3 || perms["course.view"] {
			t.Errorf("permissions %v", perms)
		}
		_, err = sr.CreateRole(ctx, systemroles.RoleInput{Name: "CONTENT  EDITOR"})
		wantErr(t, err, systemroles.ErrConflict)
		_, err = sr.CreateRole(ctx, systemroles.RoleInput{Name: "  "})
		wantErr(t, err, systemroles.ErrInvalid)

		must(t, sr.AssignRole(ctx, "7", editor.ID, "1"))
		if can(t, sr, "7", "course.update") {
			t.Error("a permission that is off was granted")
		}
		must(t, sr.SetRolePermissions(ctx, editor.ID, map[string]bool{"course.update": true, "course.view": true}))
		if !can(t, sr, "7", "course.update") || !can(t, sr, "7", "Course.Update") || can(t, sr, "7", "course.delete") || can(t, sr, "8", "course.view") {
			t.Error("wrong grants")
		}
		// An unknown permission changes nothing at all.
		wantErr(t, sr.SetRolePermissions(ctx, editor.ID, map[string]bool{"course.update": false, "x": true}), systemroles.ErrNotFound)
		if !can(t, sr, "7", "course.update") {
			t.Error("a failed change was kept")
		}

		// Rename for all roles at once. Both the key and the name are accepted.
		_, err = sr.UpdatePermission(ctx, "course.update", systemroles.PermissionInput{Key: "course.edit", Name: "Edit courses"})
		must(t, err)
		if can(t, sr, "7", "course.update") || !can(t, sr, "7", "course.edit") || !can(t, sr, "7", "Edit courses") {
			t.Error("wrong grants after the rename")
		}
		_, err = sr.AddPermission(ctx, systemroles.PermissionInput{Key: "edit courses"})
		wantErr(t, err, systemroles.ErrConflict)
		all, err := sr.Permissions(ctx)
		must(t, err)
		if len(all) != 3 || all[1].Key != "course.edit" || !slices.Equal(all[1].Roles, []int64{editor.ID}) {
			t.Errorf("permissions %+v", all)
		}

		// Values other than 1 never grant access, and a missing row is off.
		_, err = db.Exec("UPDATE system_roles_in SET in_role = '2' WHERE in_guard_name = 'course.edit'")
		must(t, err)
		if can(t, sr, "7", "course.edit") {
			t.Error("value 2 granted access")
		}
		must(t, sr.DeletePermission(ctx, "course.edit"))
		wantErr(t, sr.DeletePermission(ctx, "course.edit"), systemroles.ErrNotFound)
		if can(t, sr, "7", "course.edit") {
			t.Error("a deleted permission was granted")
		}

		wantErr(t, sr.DeleteRole(ctx, editor.ID), systemroles.ErrInUse)
		wantErr(t, sr.DeleteRole(ctx, 1), systemroles.ErrInUse)
		wantErr(t, sr.DeleteRole(ctx, 999), systemroles.ErrNotFound)
		must(t, sr.RemoveRole(ctx, "7", "1"))
		must(t, sr.RemoveRole(ctx, "7", "1"))
		must(t, sr.DeleteRole(ctx, editor.ID))
		updated, err := sr.UpdateRole(ctx, 4, systemroles.RoleInput{Name: "Learner", Description: "Follows courses"})
		must(t, err)
		if updated.GuardName != "user" || updated.Sequence != 4 || updated.Description != "Follows courses" {
			t.Errorf("role %+v", updated)
		}
	})
}

func TestAssignments(t *testing.T) {
	eachDatabase(t, func(t *testing.T, db *sql.DB, d systemroles.Dialect) {
		ctx := t.Context()
		sr := open(t, systemroles.Config{DB: db, Dialect: d, SuperAdminRoleID: 1})
		const uuid = "7b0e6c1e-4c5d-4f0a-9d5e-2f6f0c9a1b11"

		must(t, sr.AssignRole(ctx, uuid, 1, ""))
		if !can(t, sr, uuid, "anything") || can(t, sr, strings.ToUpper(uuid), "anything") {
			t.Error("wrong user is super admin")
		}
		wantErr(t, sr.AssignRole(ctx, uuid, 2, uuid), systemroles.ErrLastSuperAdmin)
		wantErr(t, sr.RemoveRole(ctx, uuid, uuid), systemroles.ErrLastSuperAdmin)
		wantErr(t, sr.AssignRole(ctx, "b", 99, uuid), systemroles.ErrNotFound)
		wantErr(t, sr.AssignRole(ctx, "", 2, uuid), systemroles.ErrInvalid)

		must(t, sr.EnsurePermissions(ctx, "report.view"))
		must(t, sr.AssignRole(ctx, "b", 1, uuid))
		must(t, sr.AssignRole(ctx, uuid, 3, "b"))
		must(t, sr.AssignRole(ctx, uuid, 3, "b"))
		role, err := sr.UserRole(ctx, uuid)
		must(t, err)
		if role.RoleID != 3 || role.RoleName != "Manager" || role.AssignedBy != "b" {
			t.Errorf("role %+v", role)
		}
		history, err := sr.History(ctx, uuid, 0, 0)
		must(t, err)
		if len(history) != 3 || history[2].RoleID != 1 || history[2].AssignedBy != "" || history[0].RoleID != 3 {
			t.Errorf("history %+v", history)
		}
		var rows, copies int
		must(t, db.QueryRow("SELECT (SELECT COUNT(*) FROM user_roles), (SELECT COUNT(*) FROM user_roles_in)").Scan(&rows, &copies))
		if rows != 2 || copies != 2 {
			t.Errorf("%d user_roles rows and %d copies", rows, copies)
		}
		must(t, sr.RemoveRole(ctx, uuid, "b"))
		_, err = sr.UserRole(ctx, uuid)
		wantErr(t, err, systemroles.ErrNotFound)
		history, err = sr.History(ctx, uuid, 1, 0)
		must(t, err)
		if len(history) != 1 || history[0].RoleID != 0 {
			t.Errorf("history %+v", history)
		}
		managers, err := sr.Users(ctx, 1, 0, 0)
		must(t, err)
		if len(managers) != 1 || managers[0].UserID != "b" {
			t.Errorf("users %+v", managers)
		}
	})
}

func TestIntegerUserIDs(t *testing.T) {
	eachDatabase(t, func(t *testing.T, db *sql.DB, d systemroles.Dialect) {
		sr := open(t, systemroles.Config{DB: db, Dialect: d, SuperAdminRoleID: 8, UserIDType: systemroles.IntegerUserID})
		must(t, sr.AssignRole(t.Context(), "42", 1, "7"))
		if can(t, sr, "42", "x") {
			t.Error("role 1 is super admin although role 8 was set")
		}
		role, err := sr.UserRole(t.Context(), "42")
		must(t, err)
		if role.UserID != "42" || role.AssignedBy != "7" {
			t.Errorf("role %+v", role)
		}
		for _, id := range []string{"42abc", "042", " 42", "x"} {
			_, err := sr.Can(t.Context(), id, "x")
			wantErr(t, err, systemroles.ErrInvalid)
		}
		// The same integer column, in an application that forgot to say so.
		loose, err := systemroles.New(systemroles.Config{DB: db, Dialect: d, SuperAdminRoleID: 1})
		must(t, err)
		if !can(t, loose, "42", "x") {
			t.Error("user 42 is not super admin")
		}
		for _, id := range []string{"42abc", "042"} {
			if ok, _ := loose.Can(t.Context(), id, "x"); ok {
				t.Errorf("%q was taken for user 42", id)
			}
		}
	})
}

// Two super admins who remove each other at the same moment must not leave the
// application without one, and many changes at once must leave one row per user.
func TestConcurrentChanges(t *testing.T) {
	eachDatabase(t, func(t *testing.T, db *sql.DB, d systemroles.Dialect) {
		ctx := t.Context()
		cfg := systemroles.Config{DB: db, Dialect: d, SuperAdminRoleID: 1}
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				sr, err := systemroles.New(cfg)
				if err == nil {
					err = errors.Join(sr.Migrate(ctx), sr.SeedDefaultRoles(ctx), sr.EnsurePermissions(ctx, "a", "b", "c"))
				}
				if err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		sr := open(t, cfg)
		all, err := sr.Permissions(ctx)
		must(t, err)
		if len(all) != 3 {
			t.Errorf("%d permissions", len(all))
		}
		for round := range 20 {
			must(t, sr.AssignRole(ctx, "a", 1, ""))
			must(t, sr.AssignRole(ctx, "b", 1, ""))
			errs := make([]error, 2)
			for i, user := range []string{"a", "b"} {
				wg.Go(func() { errs[i] = sr.AssignRole(ctx, user, 2, "") })
			}
			wg.Wait()
			admins, err := sr.Users(ctx, 1, 0, 0)
			must(t, err)
			if len(admins) != 1 {
				t.Fatalf("round %d: %d super admins, errors %v", round, len(admins), errs)
			}
		}
		for i := range 30 {
			wg.Go(func() {
				if err := sr.AssignRole(ctx, fmt.Sprint("user", i%3), int64(2+i%3), ""); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		var rows, copies int
		must(t, db.QueryRow("SELECT (SELECT COUNT(*) FROM user_roles WHERE user_id LIKE 'user%'), (SELECT COUNT(*) FROM user_roles_in WHERE user_id LIKE 'user%')").Scan(&rows, &copies))
		if rows != 3 || copies != 9 {
			t.Errorf("%d rows and %d copies", rows, copies)
		}
	})
}

type client struct {
	t *testing.T
	h http.Handler
}

func (c client) do(user, method, path, body string, header ...string) (int, string) {
	c.t.Helper()
	r := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(body))
	r.Header.Set("X-Test-User", user)
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

func TestEndpoints(t *testing.T) {
	eachDatabase(t, func(t *testing.T, db *sql.DB, d systemroles.Dialect) {
		sr := open(t, systemroles.Config{DB: db, Dialect: d, SuperAdminRoleID: 1, TrustedOrigins: []string{"https://admin.example.com"}})
		must(t, sr.AssignRole(t.Context(), "1", 1, ""))
		must(t, sr.AssignRole(t.Context(), "2", 2, "1"))
		r := chi.NewRouter()
		r.Mount("/admin/access", http.StripPrefix("/admin/access", sr.AdminHandler()))
		r.Handle("/me", sr.MeHandler())
		r.With(sr.Require("course.update")).Put("/courses/{course}", func(w http.ResponseWriter, r *http.Request) {})
		c := client{t, r}

		steps := []struct {
			method, path, body string
			want               int
			contains           string
		}{
			{"GET", "/roles", "", 200, `"guard_name":"super_admin"`},
			{"POST", "/roles", `{"name":"Editor"}`, 201, `"guard_name":"editor"`},
			{"POST", "/roles", `{"name":"Editor"}`, 409, `already exists`},
			{"POST", "/roles", `{"name":""}`, 400, `name is required`},
			{"POST", "/roles", `{"nme":"x"}`, 400, `unknown field`},
			{"POST", "/roles", `{"name":"x"}{}`, 400, `more than one`},
			{"GET", "/roles/5", "", 200, `"name":"Editor"`},
			{"GET", "/roles/99", "", 404, `not found`},
			{"GET", "/roles/x", "", 400, `invalid`},
			{"PUT", "/roles/5", `{"name":"Author"}`, 200, `"guard_name":"editor"`},
			{"POST", "/permissions", `{"key":"course.update"}`, 201, `"roles":[]`},
			{"POST", "/permissions", `{"key":"a/b"}`, 201, `"key":"a/b"`},
			{"PUT", "/permissions/a%2Fb", `{"name":"Both"}`, 200, `"name":"Both"`},
			{"DELETE", "/permissions/a%2Fb", "", 204, ``},
			{"PATCH", "/roles/5/permissions", `{"course.update":true}`, 200, `{"course.update":true}`},
			{"PATCH", "/roles/5/permissions", `{"nope":true}`, 404, `not found`},
			{"GET", "/roles/5/permissions", "", 200, `{"course.update":true}`},
			{"GET", "/permissions", "", 200, `"roles":[5]`},
			{"PUT", "/users/2/role", `{"role_id":5}`, 200, `"assigned_by":"1"`},
			{"PUT", "/users/2/role", `{"role_id":0}`, 404, `not found`},
			{"GET", "/users?role=5&limit=1", "", 200, `"user_id":"2"`},
			{"GET", "/users?limit=x", "", 400, `limit`},
			{"GET", "/users/2/role", "", 200, `"role_name":"Author"`},
			{"GET", "/users/2/history", "", 200, `"role_name":"Admin"`},
			{"DELETE", "/roles/5", "", 409, `in use by 1 users`},
			{"DELETE", "/users/1/role", "", 409, `only super admin`},
			{"PUT", "/users/1/role", `{"role_id":2}`, 409, `only super admin`},
		}
		run := func() {
			for _, s := range steps {
				status, body := c.do("1", s.method, "/admin/access"+s.path, s.body)
				if status != s.want || !strings.Contains(body, s.contains) {
					t.Errorf("%s %s %s: got %d %s, want %d %s", s.method, s.path, s.body, status, body, s.want, s.contains)
				}
				// Nobody else gets in, whatever the request.
				for user, want := range map[string]int{"": 401, "2": 403, "3": 403} {
					if status, _ := c.do(user, s.method, "/admin/access"+s.path, s.body); status != want {
						t.Errorf("%s %s as user %q: got %d, want %d", s.method, s.path, user, status, want)
					}
				}
			}
		}
		run()

		for user, want := range map[string]int{"": 401, "1": 200, "2": 200, "3": 403} {
			if got, _ := c.do(user, "PUT", "/courses/9", ""); got != want {
				t.Errorf("course as user %q: got %d, want %d", user, got, want)
			}
		}
		var me struct {
			RoleID      int64    `json:"role_id"`
			SuperAdmin  bool     `json:"super_admin"`
			Permissions []string `json:"permissions"`
		}
		_, body := c.do("2", "GET", "/me", "")
		must(t, json.Unmarshal([]byte(body), &me))
		if me.RoleID != 5 || me.SuperAdmin || !slices.Equal(me.Permissions, []string{"course.update"}) {
			t.Errorf("me %s", body)
		}
		if status, body := c.do("3", "GET", "/me", ""); status != 200 || !strings.Contains(body, `"permissions":[]`) {
			t.Errorf("me without a role: %d %s", status, body)
		}

		// A form on another website cannot use a super admin's session.
		for origin, want := range map[string]int{"https://evil.example": 403, "https://admin.example.com": 204} {
			if got, _ := c.do("1", "DELETE", "/admin/access/users/2/role", "", "Origin", origin, "Sec-Fetch-Site", "cross-site"); got != want {
				t.Errorf("origin %s: got %d, want %d", origin, got, want)
			}
		}
		if got, _ := c.do("1", "POST", "/admin/access/roles", `{"name":"x"}`, "Content-Type", "text/plain"); got != 400 {
			t.Errorf("text/plain body: got %d", got)
		}
	})
}

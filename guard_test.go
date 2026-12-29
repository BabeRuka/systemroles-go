package systemroles

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// testRoles is a SystemRoles whose grants come from a map, without a database.
func testRoles(t *testing.T, cfg Config) *SystemRoles {
	t.Helper()
	cfg.DB, cfg.Dialect = new(sql.DB), SQLite
	cfg.CurrentUser = func(r *http.Request) (string, bool) {
		id := r.Header.Get("X-Test-User")
		return id, id != ""
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.load = func(_ context.Context, id string) (Grants, error) {
		switch id {
		case "admin":
			return Grants{UserID: id, RoleID: 1, SuperAdmin: true}, nil
		case "editor":
			return Grants{UserID: id, RoleID: 2, allowed: map[string]bool{"course.update": true}}, nil
		case "broken":
			return Grants{}, errors.New("database is down")
		}
		return Grants{UserID: id}, nil
	}
	return s
}

func get(h http.Handler, user string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("X-Test-User", user)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

var okHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})

func TestRequire(t *testing.T) {
	s := testRoles(t, Config{})
	for _, tc := range []struct {
		user  string
		guard func(http.Handler) http.Handler
		want  int
	}{
		{"", s.Require("course.update"), 401},
		{"editor", s.Require("course.update"), 200},
		{"editor", s.Require("COURSE.UPDATE"), 200},
		{"editor", s.Require("course.delete"), 403},
		{"editor", s.Require("course.delete", "course.update"), 200},
		{"editor", s.Require(""), 403},
		{"nobody", s.Require("course.update"), 403},
		{"broken", s.Require("course.update"), 500},
		{"admin", s.Require("course.delete"), 200},
		{"editor", s.RequireSuperAdmin(), 403},
		{"admin", s.RequireSuperAdmin(), 200},
	} {
		if got := get(tc.guard(okHandler), tc.user).Code; got != tc.want {
			t.Errorf("user %q: got %d, want %d", tc.user, got, tc.want)
		}
	}
}

func TestLogOnly(t *testing.T) {
	var seen []Refusal
	s := testRoles(t, Config{LogOnly: true, OnRefused: func(_ *http.Request, r Refusal) { seen = append(seen, r) }})
	for _, user := range []string{"", "editor", "broken"} {
		if got := get(s.Require("course.delete")(okHandler), user).Code; got != 200 {
			t.Errorf("user %q was refused with %d", user, got)
		}
	}
	if len(seen) != 3 || seen[0].Status != 401 || seen[1].Status != 403 || seen[1].UserID != "editor" || seen[2].Status != 500 || !seen[1].LogOnly {
		t.Errorf("reported %+v", seen)
	}
	// The endpoints for managing roles stay closed.
	for user, want := range map[string]int{"": 401, "editor": 403, "broken": 500} {
		if got := get(s.AdminHandler(), user).Code; got != want {
			t.Errorf("AdminHandler, user %q: got %d, want %d", user, got, want)
		}
	}
}

func TestFromContext(t *testing.T) {
	s := testRoles(t, Config{})
	loads := 0
	load := s.load
	s.load = func(ctx context.Context, id string) (Grants, error) { loads++; return load(ctx, id) }
	h := s.Require("course.update")(s.Require("course.update")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if g, ok := FromContext(r.Context()); !ok || g.UserID != "editor" || !g.Can("course.update") {
			t.Errorf("grants %+v, %v", g, ok)
		}
	})))
	if get(h, "editor"); loads != 1 {
		t.Errorf("loaded the grants %d times", loads)
	}
}

func TestNew(t *testing.T) {
	db := new(sql.DB)
	for name, cfg := range map[string]Config{
		"no database":    {Dialect: MySQL},
		"no dialect":     {DB: db},
		"negative role":  {DB: db, Dialect: MySQL, SuperAdminRoleID: -1},
		"invalid origin": {DB: db, Dialect: MySQL, TrustedOrigins: []string{"example.com"}},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestCheckUserID(t *testing.T) {
	for id, want := range map[string][2]bool{ // text, integer
		"7": {true, true}, "7b0e6c1e-4c5d-4f0a-9d5e-2f6f0c9a1b11": {true, false},
		"": {}, " 7": {}, "7 ": {}, "7\n": {}, "07": {true, false}, "7abc": {true, false}, "-7": {true, false},
	} {
		if got := [2]bool{checkUserID(id, TextUserID) == nil, checkUserID(id, IntegerUserID) == nil}; got != want {
			t.Errorf("%q: got %v, want %v", id, got, want)
		}
	}
}

package systemroles

import "net/http"

// AdminHandler returns the JSON endpoints for managing roles. Only the super
// admin can use them, also with LogOnly. Mount it under any path:
//
//	mux.Handle("/admin/access/", http.StripPrefix("/admin/access", sr.AdminHandler()))
func (s *SystemRoles) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	handle := func(pattern string, fn func(w http.ResponseWriter, r *http.Request) (int, any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			status, body, err := fn(w, r)
			switch {
			case err != nil:
				if writeError(w, err) {
					s.fail(r, err)
				}
			case status == http.StatusNoContent:
				w.WriteHeader(status)
			default:
				writeJSON(w, status, body)
			}
		})
	}
	type result = func(http.ResponseWriter, *http.Request) (int, any, error)
	byRole := func(fn func(w http.ResponseWriter, r *http.Request, id int64) (int, any, error)) result {
		return func(w http.ResponseWriter, r *http.Request) (int, any, error) {
			id, err := pathID(r, "role")
			if err != nil {
				return 0, nil, err
			}
			return fn(w, r, id)
		}
	}
	paged := func(fn func(r *http.Request, limit, offset int) (any, error)) result {
		return func(w http.ResponseWriter, r *http.Request) (int, any, error) {
			limit, err := queryInt(r, "limit")
			if err != nil {
				return 0, nil, err
			}
			offset, err := queryInt(r, "offset")
			if err != nil {
				return 0, nil, err
			}
			v, err := fn(r, limit, offset)
			return http.StatusOK, v, err
		}
	}

	handle("GET /roles", func(w http.ResponseWriter, r *http.Request) (int, any, error) {
		v, err := s.Roles(r.Context())
		return http.StatusOK, v, err
	})
	handle("POST /roles", func(w http.ResponseWriter, r *http.Request) (int, any, error) {
		var in RoleInput
		if err := readJSON(w, r, &in); err != nil {
			return 0, nil, err
		}
		v, err := s.CreateRole(r.Context(), in)
		return http.StatusCreated, v, err
	})
	handle("GET /roles/{role}", byRole(func(w http.ResponseWriter, r *http.Request, id int64) (int, any, error) {
		v, err := s.Role(r.Context(), id)
		return http.StatusOK, v, err
	}))
	handle("PUT /roles/{role}", byRole(func(w http.ResponseWriter, r *http.Request, id int64) (int, any, error) {
		var in RoleInput
		if err := readJSON(w, r, &in); err != nil {
			return 0, nil, err
		}
		v, err := s.UpdateRole(r.Context(), id, in)
		return http.StatusOK, v, err
	}))
	handle("DELETE /roles/{role}", byRole(func(w http.ResponseWriter, r *http.Request, id int64) (int, any, error) {
		return http.StatusNoContent, nil, s.DeleteRole(r.Context(), id)
	}))
	handle("GET /roles/{role}/permissions", byRole(func(w http.ResponseWriter, r *http.Request, id int64) (int, any, error) {
		v, err := s.RolePermissions(r.Context(), id)
		return http.StatusOK, v, err
	}))
	handle("PATCH /roles/{role}/permissions", byRole(func(w http.ResponseWriter, r *http.Request, id int64) (int, any, error) {
		var in map[string]bool
		if err := readJSON(w, r, &in); err != nil {
			return 0, nil, err
		}
		if err := s.SetRolePermissions(r.Context(), id, in); err != nil {
			return 0, nil, err
		}
		v, err := s.RolePermissions(r.Context(), id)
		return http.StatusOK, v, err
	}))

	handle("GET /permissions", func(w http.ResponseWriter, r *http.Request) (int, any, error) {
		v, err := s.Permissions(r.Context())
		return http.StatusOK, v, err
	})
	handle("POST /permissions", func(w http.ResponseWriter, r *http.Request) (int, any, error) {
		var in PermissionInput
		if err := readJSON(w, r, &in); err != nil {
			return 0, nil, err
		}
		v, err := s.AddPermission(r.Context(), in)
		return http.StatusCreated, v, err
	})
	handle("PUT /permissions/{permission}", func(w http.ResponseWriter, r *http.Request) (int, any, error) {
		var in PermissionInput
		if err := readJSON(w, r, &in); err != nil {
			return 0, nil, err
		}
		v, err := s.UpdatePermission(r.Context(), r.PathValue("permission"), in)
		return http.StatusOK, v, err
	})
	handle("DELETE /permissions/{permission}", func(w http.ResponseWriter, r *http.Request) (int, any, error) {
		return http.StatusNoContent, nil, s.DeletePermission(r.Context(), r.PathValue("permission"))
	})

	handle("GET /users", paged(func(r *http.Request, limit, offset int) (any, error) {
		role, err := queryInt(r, "role")
		if err != nil {
			return nil, err
		}
		return s.Users(r.Context(), int64(role), limit, offset)
	}))
	handle("GET /users/{user}/role", func(w http.ResponseWriter, r *http.Request) (int, any, error) {
		v, err := s.UserRole(r.Context(), r.PathValue("user"))
		return http.StatusOK, v, err
	})
	handle("PUT /users/{user}/role", func(w http.ResponseWriter, r *http.Request) (int, any, error) {
		var in struct {
			RoleID int64 `json:"role_id"`
		}
		if err := readJSON(w, r, &in); err != nil {
			return 0, nil, err
		}
		user := r.PathValue("user")
		g, _ := FromContext(r.Context())
		if err := s.AssignRole(r.Context(), user, in.RoleID, g.UserID); err != nil {
			return 0, nil, err
		}
		v, err := s.UserRole(r.Context(), user)
		return http.StatusOK, v, err
	})
	handle("DELETE /users/{user}/role", func(w http.ResponseWriter, r *http.Request) (int, any, error) {
		g, _ := FromContext(r.Context())
		return http.StatusNoContent, nil, s.RemoveRole(r.Context(), r.PathValue("user"), g.UserID)
	})
	handle("GET /users/{user}/history", paged(func(r *http.Request, limit, offset int) (any, error) {
		return s.History(r.Context(), r.PathValue("user"), limit, offset)
	}))

	return crossOrigin(s.cfg.TrustedOrigins, s.guard(nil, false, s.respondJSON)(mux))
}

// MeHandler tells a signed-in user, or the front end acting for them, which
// role and permissions they have. Hiding a button with it is a convenience: the
// server still has to check every request.
func (s *SystemRoles) MeHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g, status := s.check(r, nil)
		if status == http.StatusUnauthorized || status == http.StatusInternalServerError {
			s.respondJSON(w, r, status)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"user_id": g.UserID, "role_id": g.RoleID, "super_admin": g.SuperAdmin, "permissions": g.Permissions(),
		})
	})
}

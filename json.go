package systemroles

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
)

const maxBody = 1 << 20

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeMessage(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

// writeError answers with the status that fits the error. Only messages made
// by this package reach the client, never those of the database.
func writeError(w http.ResponseWriter, err error) (internal bool) {
	for _, e := range []struct {
		kind   error
		status int
	}{
		{ErrInvalid, http.StatusBadRequest},
		{ErrNotFound, http.StatusNotFound},
		{ErrConflict, http.StatusConflict},
		{ErrInUse, http.StatusConflict},
	} {
		if errors.Is(err, e.kind) {
			message := err.Error()
			if fromDatabase(err) {
				message = e.kind.Error()
			}
			writeMessage(w, e.status, message)
			return false
		}
	}
	writeMessage(w, http.StatusInternalServerError, "internal error")
	return true
}

// fromDatabase reports whether dbError made the error from a driver's error.
func fromDatabase(err error) bool {
	for err != nil {
		if _, ok := err.(interface{ Unwrap() []error }); ok {
			return true
		}
		err = errors.Unwrap(err)
	}
	return false
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) error {
	if kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || kind != "application/json" {
		return fmt.Errorf("%w: send application/json", ErrInvalid)
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return fmt.Errorf("%w JSON: %v", ErrInvalid, err)
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("%w JSON: more than one value", ErrInvalid)
	}
	return nil
}

func pathID(r *http.Request, name string) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("%w: %s", ErrInvalid, name)
	}
	return id, nil
}

// queryInt reads a whole number from the query string, or 0 when it is absent.
func queryInt(r *http.Request, name string) (int, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%w: %s", ErrInvalid, name)
	}
	return n, nil
}

// crossOrigin stops other websites from sending requests in a signed-in
// user's name. Requests from outside a browser are not affected.
func crossOrigin(trusted []string, next http.Handler) http.Handler {
	p := http.NewCrossOriginProtection()
	for _, o := range trusted {
		p.AddTrustedOrigin(o) // New has checked it.
	}
	p.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeMessage(w, http.StatusForbidden, "cross-origin request refused")
	}))
	return p.Handler(next)
}

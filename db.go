package systemroles

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
)

// Dialect is the kind of database behind Config.DB.
type Dialect int

const (
	MySQL      Dialect = iota + 1 // MySQL 8 and MariaDB
	PostgreSQL                    // PostgreSQL, with any database/sql driver
	SQLite                        // SQLite 3.24 or newer
)

// UserIDType is the column type for user IDs in tables that Migrate creates.
// It does not change tables that already exist.
type UserIDType int

const (
	// TextUserID stores any ID up to 191 characters, such as a UUID.
	TextUserID UserIDType = iota
	// IntegerUserID stores whole numbers, so the column can be joined to an
	// integer users.id. Other IDs are refused.
	IntegerUserID
)

var (
	// ErrNotFound means the record does not exist.
	ErrNotFound = errors.New("not found")
	// ErrConflict means a unique value is already taken.
	ErrConflict = errors.New("already exists")
	// ErrInvalid means the input cannot be accepted.
	ErrInvalid = errors.New("invalid")
	// ErrInUse means other records still depend on this one.
	ErrInUse = errors.New("in use")
)

const (
	timeLayout  = "2006-01-02 15:04:05"
	maxIDLength = 191
)

type querier interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// conn runs queries written with ? placeholders on any supported database.
type conn struct {
	q       querier
	dialect Dialect
}

func (c conn) sql(query string) string {
	if c.dialect != PostgreSQL {
		return query
	}
	var b strings.Builder
	n := 0
	for _, r := range query {
		if r == '?' {
			n++
			fmt.Fprintf(&b, "$%d", n)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func (c conn) exec(ctx context.Context, query string, args ...any) error {
	_, err := c.q.ExecContext(ctx, c.sql(query), args...)
	return dbError(err)
}

func (c conn) row(ctx context.Context, query string, args ...any) *sql.Row {
	return c.q.QueryRowContext(ctx, c.sql(query), args...)
}

// insert runs an INSERT and returns the new value of the idColumn.
func (c conn) insert(ctx context.Context, idColumn, query string, args ...any) (int64, error) {
	if c.dialect == PostgreSQL {
		var id int64
		err := c.row(ctx, query+" RETURNING "+idColumn, args...).Scan(&id)
		return id, dbError(err)
	}
	res, err := c.q.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, dbError(err)
	}
	return res.LastInsertId()
}

func (c conn) count(ctx context.Context, query string, args ...any) (int, error) {
	var n int
	err := c.row(ctx, query, args...).Scan(&n)
	return n, err
}

// forUpdate locks the selected rows until the transaction ends. SQLite has no
// row locks and allows only one writer at a time.
func (c conn) forUpdate() string {
	if c.dialect == SQLite {
		return ""
	}
	return " FOR UPDATE"
}

// collect runs a query and calls scan for every row.
func collect[T any](ctx context.Context, c conn, scan func(*sql.Rows) (T, error), query string, args ...any) ([]T, error) {
	rows, err := c.q.QueryContext(ctx, c.sql(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func inTx(ctx context.Context, db *sql.DB, d Dialect, fn func(conn) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(conn{tx, d}); err != nil {
		return err
	}
	return dbError(tx.Commit())
}

// dbError turns unique and foreign key failures into ErrConflict and ErrInUse
// without importing a driver.
func dbError(err error) error {
	if err == nil {
		return nil
	}
	var state interface{ SQLState() string }
	if errors.As(err, &state) {
		switch state.SQLState() {
		case "23505":
			return fmt.Errorf("%w: %w", ErrConflict, err)
		case "23503", "23001":
			return fmt.Errorf("%w: %w", ErrInUse, err)
		}
	}
	msg := err.Error()
	switch {
	case strings.HasPrefix(msg, "Error 1062"), strings.Contains(msg, "UNIQUE constraint failed"):
		return fmt.Errorf("%w: %w", ErrConflict, err)
	case strings.HasPrefix(msg, "Error 1451"), strings.HasPrefix(msg, "Error 1452"),
		strings.Contains(msg, "FOREIGN KEY constraint failed"):
		return fmt.Errorf("%w: %w", ErrInUse, err)
	}
	return err
}

// dbTime reads a date column as the clock time in loc, whatever type and zone
// the driver returns.
type dbTime struct {
	loc  *time.Location
	time time.Time
}

func (t *dbTime) Scan(src any) error {
	switch v := src.(type) {
	case nil:
		t.time = time.Time{}
	case time.Time:
		t.time = time.Date(v.Year(), v.Month(), v.Day(), v.Hour(), v.Minute(), v.Second(), 0, t.loc)
	case []byte:
		return t.parse(string(v))
	case string:
		return t.parse(v)
	default:
		return fmt.Errorf("cannot read %T as a time", src)
	}
	return nil
}

func (t *dbTime) parse(s string) (err error) {
	if len(s) > len(timeLayout) {
		s = s[:len(timeLayout)]
	}
	t.time, err = time.ParseInLocation(timeLayout, strings.Replace(s, "T", " ", 1), t.loc)
	return err
}

// checkUserID refuses IDs that a database could treat as equal to another ID.
func checkUserID(id string, kind UserIDType) error {
	if id == "" || len(id) > maxIDLength || strings.TrimSpace(id) != id || strings.ContainsFunc(id, unicode.IsControl) {
		return fmt.Errorf("%w: user ID", ErrInvalid)
	}
	if kind == IntegerUserID {
		if len(id) > 18 || id[0] == '0' || strings.Trim(id, "0123456789") != "" {
			return fmt.Errorf("%w: user ID must be a whole number", ErrInvalid)
		}
	}
	return nil
}

// checkText trims a value and checks its length in characters.
func checkText(name, value string, required bool, max int) (string, error) {
	value = strings.TrimSpace(value)
	if required && value == "" {
		return "", fmt.Errorf("%w: %s is required", ErrInvalid, name)
	}
	if len([]rune(value)) > max {
		return "", fmt.Errorf("%w: %s is longer than %d characters", ErrInvalid, name, max)
	}
	if strings.ContainsRune(value, 0) {
		return "", fmt.Errorf("%w: %s", ErrInvalid, name)
	}
	return value, nil
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

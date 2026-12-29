package systemroles

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"strings"
	"time"
)

// step is one schema change. Steps never change once released: add new ones at
// the end of the list.
type step struct {
	sql   string
	index *index
}

type index struct {
	name, table, columns string
	unique               bool
}

func (ix index) sql(d Dialect) string {
	unique, exists := "", ""
	if ix.unique {
		unique = "UNIQUE "
	}
	if d != MySQL {
		exists = "IF NOT EXISTS "
	}
	return fmt.Sprintf("CREATE %sINDEX %s%s ON %s (%s)", unique, exists, ix.name, ix.table, ix.columns)
}

// ddl fills in the column types of the database.
func ddl(sql string, d Dialect, ids UserIDType) string {
	types := map[Dialect][]string{
		MySQL: {"{pk}", "BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY", "{ref}", "BIGINT UNSIGNED",
			"{time}", "DATETIME", "{end}", "ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"},
		PostgreSQL: {"{pk}", "BIGSERIAL PRIMARY KEY", "{ref}", "BIGINT", "{time}", "TIMESTAMP", "{end}", ""},
		SQLite:     {"{pk}", "INTEGER PRIMARY KEY AUTOINCREMENT", "{ref}", "INTEGER", "{time}", "DATETIME", "{end}", ""},
	}[d]
	user := "VARCHAR(191)"
	switch {
	case ids == IntegerUserID && d == MySQL:
		user = "BIGINT UNSIGNED"
	case ids == IntegerUserID:
		user = "BIGINT"
	case d == MySQL:
		// Binary comparison, so that "abc" and "ABC" are two users.
		user = "VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin"
	}
	return strings.NewReplacer(append(types, "{user}", user)...).Replace(sql)
}

// runSteps applies the steps that the log table does not list yet. It holds a
// lock, so several copies of an application can start at the same time.
func runSteps(ctx context.Context, cfg *Config, log string, steps []step) (err error) {
	db, err := cfg.DB.Conn(ctx)
	if err != nil {
		return err
	}
	defer db.Close()
	c := conn{db, cfg.Dialect}

	switch cfg.Dialect {
	case MySQL:
		if got, err := c.count(ctx, "SELECT COALESCE(GET_LOCK(?, 60), 0)", log); err != nil || got != 1 {
			return errors.Join(errors.New("cannot lock the database for migration"), err)
		}
		defer func() { db.ExecContext(context.WithoutCancel(ctx), "DO RELEASE_LOCK(?)", log) }()
	case PostgreSQL:
		h := fnv.New32a()
		h.Write([]byte(log))
		key := int64(h.Sum32())
		if err := c.exec(ctx, "SELECT pg_advisory_lock(?)", key); err != nil {
			return err
		}
		defer func() { conn{db, PostgreSQL}.exec(context.WithoutCancel(ctx), "SELECT pg_advisory_unlock(?)", key) }()
	}

	if err := c.exec(ctx, ddl("CREATE TABLE IF NOT EXISTS "+log+" (version INTEGER NOT NULL PRIMARY KEY, applied_at {time} NOT NULL) {end}", cfg.Dialect, cfg.UserIDType)); err != nil {
		return err
	}
	done, err := c.count(ctx, "SELECT COALESCE(MAX(version), 0) FROM "+log)
	if err != nil {
		return err
	}
	for i := done; i < len(steps); i++ {
		if err := runStep(ctx, c, cfg.UserIDType, steps[i]); err != nil {
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
		if err := c.exec(ctx, "INSERT INTO "+log+" (version, applied_at) VALUES (?, ?)", i+1, time.Now().In(cfg.Location).Format(timeLayout)); err != nil {
			return err
		}
	}
	return nil
}

func runStep(ctx context.Context, c conn, ids UserIDType, s step) error {
	if s.index == nil {
		return c.exec(ctx, ddl(s.sql, c.dialect, ids))
	}
	if c.dialect == MySQL {
		n, err := c.count(ctx, "SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ?", s.index.table, s.index.name)
		if err != nil || n > 0 {
			return err
		}
	}
	err := c.exec(ctx, s.index.sql(c.dialect))
	if errors.Is(err, ErrConflict) {
		return fmt.Errorf("table %s has rows with the same %s; remove the duplicates and run Migrate again: %w", s.index.table, s.index.columns, err)
	}
	return err
}

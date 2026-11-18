// Package dbtest gives integration tests an isolated, migrated PostgreSQL
// schema.
//
// Tests that need a database call New. When MOTOR_TEST_DATABASE_URL is not
// set the test is skipped, so `go test ./...` stays runnable without
// infrastructure.
package dbtest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"testing"

	"gorm.io/gorm"

	"github.com/gatework/motor/internal/config"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/migrations"
)

// EnvURL names the variable that points tests at a PostgreSQL database.
const EnvURL = "MOTOR_TEST_DATABASE_URL"

// New creates a fresh schema, applies every migration to it and returns a
// handle whose search_path is that schema. The schema is dropped when the
// test ends.
func New(tb testing.TB) *gorm.DB {
	tb.Helper()
	db, _ := NewWithURL(tb)
	return db
}

// NewWithURL is New that also returns a connection URL for the schema, for
// tests that open their own connections.
func NewWithURL(tb testing.TB) (*gorm.DB, string) {
	tb.Helper()
	base := os.Getenv(EnvURL)
	if base == "" {
		tb.Skip(EnvURL + " is not set")
	}
	schema := "t_" + randomSuffix()
	admin := open(tb, base)
	url := withSearchPath(tb, base, schema)
	db := open(tb, url)
	// Cleanups run last-in first-out: close the test handle, drop the
	// schema, then close the admin handle.
	tb.Cleanup(func() {
		if err := database.Close(admin); err != nil {
			tb.Errorf("close admin handle: %v", err)
		}
	})
	tb.Cleanup(func() {
		serialized(tb, admin, func() error { return admin.Exec("DROP SCHEMA " + schema + " CASCADE").Error })
	})
	tb.Cleanup(func() {
		if err := database.Close(db); err != nil {
			tb.Errorf("close test handle: %v", err)
		}
	})
	serialized(tb, admin, func() error {
		if err := admin.Exec("CREATE SCHEMA " + schema).Error; err != nil {
			return fmt.Errorf("create schema: %w", err)
		}
		m, err := database.NewMigrator(db, migrations.FS)
		if err != nil {
			return err
		}
		_, err = m.Up(context.WithoutCancel(tb.Context()))
		return err
	})
	return db, url
}

// setupLock is the advisory lock that serialises creating and dropping test
// schemas across test processes. Each schema has around a hundred tables;
// doing many at once exhausts PostgreSQL's lock table.
const setupLock = 727_001

func serialized(tb testing.TB, admin *gorm.DB, fn func() error) {
	tb.Helper()
	sqlDB, err := admin.DB()
	if err != nil {
		tb.Fatalf("admin handle: %v", err)
	}
	ctx := context.WithoutCancel(tb.Context())
	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		tb.Fatalf("admin connection: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock($1)", setupLock); err != nil {
		tb.Fatalf("lock schema setup: %v", err)
	}
	defer func() { _, _ = conn.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", setupLock) }()
	if err := fn(); err != nil {
		tb.Errorf("schema setup: %v", err)
		tb.FailNow()
	}
}

func open(tb testing.TB, dsn string) *gorm.DB {
	tb.Helper()
	db, err := database.Open(tb.Context(), config.Database{URL: dsn, MaxOpenConns: 4, MaxIdleConns: 1}, slog.New(slog.DiscardHandler))
	if err != nil {
		tb.Fatalf("open database: %v", err)
	}
	return db
}

func withSearchPath(tb testing.TB, dsn, schema string) string {
	tb.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		tb.Fatalf("parse %s: %v", EnvURL, err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String()
}

func randomSuffix() string {
	var b [6]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never returns an error
	return hex.EncodeToString(b[:])
}

// Package dbtest gives integration tests an isolated, migrated PostgreSQL
// schema.
//
// Tests that need a database call New. When MOTOR_TEST_DATABASE_URL is not
// set the test is skipped, so `go test ./...` stays runnable without
// infrastructure.
package dbtest

import (
	"crypto/rand"
	"encoding/hex"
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
	if err := admin.Exec("CREATE SCHEMA " + schema).Error; err != nil {
		tb.Fatalf("create schema: %v", err)
	}
	tb.Cleanup(func() {
		if err := admin.Exec("DROP SCHEMA " + schema + " CASCADE").Error; err != nil {
			tb.Errorf("drop schema: %v", err)
		}
		if err := database.Close(admin); err != nil {
			tb.Errorf("close admin handle: %v", err)
		}
	})

	url := withSearchPath(tb, base, schema)
	db := open(tb, url)
	tb.Cleanup(func() {
		if err := database.Close(db); err != nil {
			tb.Errorf("close test handle: %v", err)
		}
	})
	m, err := database.NewMigrator(db, migrations.FS)
	if err != nil {
		tb.Fatalf("migrator: %v", err)
	}
	if _, err := m.Up(tb.Context()); err != nil {
		tb.Fatalf("migrate: %v", err)
	}
	return db, url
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

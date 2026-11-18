package app_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/gatework/motor/internal/app"
	"github.com/gatework/motor/internal/config"
	"github.com/gatework/motor/internal/platform/database/dbtest"
)

// envRedis points the HTTP tests at a Redis database they may flush.
const envRedis = "MOTOR_TEST_REDIS_ADDR"

type client struct {
	t     *testing.T
	h     http.Handler
	token string
}

type envelope struct {
	Code   int             `json:"code"`
	Msg    string          `json:"msg"`
	Reason string          `json:"reason"`
	Data   json.RawMessage `json:"data"`
}

func (c *client) do(method, path string, body any) (int, envelope) {
	c.t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			c.t.Fatal(err)
		}
	}
	req := httptest.NewRequestWithContext(c.t.Context(), method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	var env envelope
	if strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			c.t.Fatalf("%s %s: decode %q: %v", method, path, rec.Body.String(), err)
		}
	}
	return rec.Code, env
}

func (c *client) login(username, password string) {
	c.t.Helper()
	status, env := c.do(http.MethodPost, "/api/v1/session", map[string]string{"username": username, "password": password})
	if status != http.StatusOK {
		c.t.Fatalf("login %s: %d %s", username, status, env.Msg)
	}
	var tok struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(env.Data, &tok); err != nil || tok.Token == "" {
		c.t.Fatalf("login %s: no token in %s", username, env.Data)
	}
	c.token = tok.Token
}

func newApp(t *testing.T) http.Handler {
	t.Helper()
	db, url := dbtest.NewWithURL(t)
	addr := os.Getenv(envRedis)
	if addr == "" {
		t.Skip(envRedis + " is not set")
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr, DB: 15})
	if err := rdb.FlushDB(t.Context()).Err(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rdb.Close() })
	if _, err := app.Seed(t.Context(), db, "123456"); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{
		Database: config.Database{URL: url, MaxOpenConns: 4, MaxIdleConns: 1, SlowThreshold: time.Second},
		Redis:    config.Redis{Addr: addr, DB: 15},
		Auth:     config.Auth{JWTSecret: strings.Repeat("k", 32), TokenTTL: time.Hour, LoginAttempts: 100, LoginWindow: time.Minute},
		Worker:   config.Worker{Concurrency: 1},
		Shutdown: config.Shutdown{Timeout: time.Second},
		HTTP:     config.HTTP{UploadDir: t.TempDir(), UploadMaxBytes: 1 << 20},
		Device:   config.Device{HostKeyPolicy: "strict"},
		Deploy:   config.Deploy{TargetTimeout: time.Minute, MaxTargets: 10, MaxScriptBytes: 1024},
		Firewall: config.Firewall{SnapshotDir: t.TempDir()},
	}
	a, err := app.New(t.Context(), cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	h, err := a.Handler()
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// TestHTTP_AccessControl walks one operator through the API: an admin
// creates a role and a user, and the user can do exactly what the role
// grants until the grant is revoked.
func TestHTTP_AccessControl(t *testing.T) {
	h := newApp(t)
	admin := &client{t: t, h: h}
	if status, env := admin.do(http.MethodGet, "/api/v1/me", nil); status != http.StatusUnauthorized || env.Reason != "unauthenticated" {
		t.Fatalf("anonymous /me = %d %s", status, env.Reason)
	}
	admin.login("admin", "123456")

	status, env := admin.do(http.MethodPost, "/api/v1/roles", map[string]any{
		"key": "viewer", "name": "只读", "status": "active",
		"permissions": []string{"network:circuit:list", "network:circuit:query"},
	})
	if status != http.StatusOK {
		t.Fatalf("create role: %d %s", status, env.Msg)
	}
	var role struct{ ID int64 }
	_ = json.Unmarshal(env.Data, &role)
	status, env = admin.do(http.MethodPost, "/api/v1/users", map[string]any{
		"username": "bob", "password": "bob12345", "status": "active", "roleIds": []int64{role.ID},
	})
	if status != http.StatusOK {
		t.Fatalf("create user: %d %s", status, env.Msg)
	}

	bob := &client{t: t, h: h}
	bob.login("bob", "bob12345")
	cases := []struct {
		method, path string
		body         any
		want         int
	}{
		{http.MethodGet, "/api/v1/circuits", nil, http.StatusOK},
		{http.MethodGet, "/api/v1/circuits/999", nil, http.StatusNotFound},
		{http.MethodPost, "/api/v1/circuits", map[string]any{}, http.StatusForbidden},
		{http.MethodGet, "/api/v1/users", nil, http.StatusForbidden},
		{http.MethodGet, "/api/v1/nope", nil, http.StatusNotFound},
	}
	for _, tc := range cases {
		if got, env := bob.do(tc.method, tc.path, tc.body); got != tc.want {
			t.Errorf("bob %s %s = %d (%s), want %d", tc.method, tc.path, got, env.Reason, tc.want)
		}
	}

	status, _ = admin.do(http.MethodPut, fmt.Sprintf("/api/v1/roles/%d", role.ID), map[string]any{
		"key": "viewer", "name": "只读", "status": "active", "permissions": []string{},
	})
	if status != http.StatusOK {
		t.Fatalf("revoke: %d", status)
	}
	if got, _ := bob.do(http.MethodGet, "/api/v1/circuits", nil); got != http.StatusForbidden {
		t.Fatalf("bob after revoke = %d, want 403", got)
	}

	if got, _ := bob.do(http.MethodDelete, "/api/v1/session", nil); got != http.StatusOK {
		t.Fatalf("logout = %d", got)
	}
	if got, _ := bob.do(http.MethodGet, "/api/v1/me", nil); got != http.StatusUnauthorized {
		t.Fatalf("token after logout = %d, want 401", got)
	}

	status, env = admin.do(http.MethodGet, "/api/v1/audit/operations?pageSize=50", nil)
	if status != http.StatusOK || !strings.Contains(string(env.Data), "/api/v1/roles/:id") {
		t.Fatalf("operation log does not record the role change: %d %s", status, env.Data)
	}
}

// TestHTTP_ValidationNamesJSONFields checks that binding errors speak the
// client's field names and come back as 400 with a stable reason.
func TestHTTP_ValidationNamesJSONFields(t *testing.T) {
	h := newApp(t)
	c := &client{t: t, h: h}
	status, env := c.do(http.MethodPost, "/api/v1/session", map[string]string{})
	if status != http.StatusBadRequest || env.Reason != "invalid_request" || !strings.Contains(env.Msg, "username") {
		t.Fatalf("empty login = %d %s %q", status, env.Reason, env.Msg)
	}
}

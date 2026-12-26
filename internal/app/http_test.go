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
	"gorm.io/gorm"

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

func expectEndpoint(c *client, status int, method, path string, body any) envelope {
	c.t.Helper()
	got, env := c.do(method, path, body)
	if got != status || env.Code != status {
		c.t.Fatalf("%s %s = %d %+v, want %d", method, path, got, env, status)
	}
	return env
}

func responseData[T any](t *testing.T, env envelope) T {
	t.Helper()
	var value T
	if err := json.Unmarshal(env.Data, &value); err != nil {
		t.Fatalf("decode response %s: %v", env.Data, err)
	}
	return value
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

func newApp(t *testing.T, options ...func(*config.Config)) (http.Handler, *gorm.DB) {
	t.Helper()
	a, db := newTestApp(t, options...)
	h, err := a.Handler()
	if err != nil {
		t.Fatal(err)
	}
	return h, db
}

func newTestApp(t *testing.T, options ...func(*config.Config)) (*app.App, *gorm.DB) {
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
		Firemon:  config.Firemon{SnapshotDir: t.TempDir()},
	}
	for _, apply := range options {
		apply(&cfg)
	}
	a, err := app.New(t.Context(), cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a, db
}

func TestHTTP_DictionaryDetail(t *testing.T) {
	h, _ := newApp(t)
	admin := &client{t: t, h: h}
	admin.login("admin", "123456")

	status, env := admin.do(http.MethodPost, "/api/v1/dictionaries", map[string]string{
		"code": "transport", "name": "Transport", "status": "active",
	})
	if status != http.StatusOK {
		t.Fatalf("create dictionary: %d %s", status, env.Msg)
	}
	var dictionary struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(env.Data, &dictionary); err != nil || dictionary.ID == 0 {
		t.Fatalf("decode dictionary ID: %d, %v", dictionary.ID, err)
	}
	path := fmt.Sprintf("/api/v1/dictionaries/%d", dictionary.ID)
	status, env = admin.do(http.MethodGet, path, nil)
	if status != http.StatusOK || !strings.Contains(string(env.Data), `"code":"transport"`) {
		t.Fatalf("get dictionary: %d %s", status, env.Data)
	}
	anonymous := &client{t: t, h: h}
	if status, _ := anonymous.do(http.MethodGet, path, nil); status != http.StatusUnauthorized {
		t.Fatalf("anonymous dictionary detail: %d", status)
	}
	missing := fmt.Sprintf("/api/v1/dictionaries/%d", dictionary.ID+1)
	if status, env := admin.do(http.MethodGet, missing, nil); status != http.StatusNotFound || env.Reason != "system.dictionary_not_found" {
		t.Fatalf("missing dictionary: %d %s", status, env.Reason)
	}
}

// TestHTTP_AccessControl walks one operator through the API: an admin
// creates a role and a user, and the user can do exactly what the role
// grants until the grant is revoked.
func TestHTTP_AccessControl(t *testing.T) {
	h, db := newApp(t)
	admin := &client{t: t, h: h}
	if status, env := admin.do(http.MethodGet, "/api/v1/me", nil); status != http.StatusUnauthorized || env.Reason != "unauthenticated" {
		t.Fatalf("anonymous /me = %d %s", status, env.Reason)
	}
	admin.login("admin", "123456")

	status, env := admin.do(http.MethodPost, "/api/v1/roles", map[string]any{
		"key": "viewer", "name": "只读", "status": "active",
		"permissions": []string{"network:circuit:list", "network:circuit:query", "network:firemon:list"},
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
		{http.MethodGet, "/api/v1/netops/circuits", nil, http.StatusOK},
		{http.MethodGet, "/api/v1/netops/port-bindings", nil, http.StatusForbidden},
		{http.MethodPost, "/api/v1/netops/assessments", map[string]any{}, http.StatusForbidden},
		{http.MethodPost, "/api/v1/netops/fabrics/changes/1/reviews", map[string]any{}, http.StatusForbidden},
		{http.MethodGet, "/api/v1/netops/circuits/999", nil, http.StatusNotFound},
		{http.MethodPost, "/api/v1/netops/circuits", map[string]any{}, http.StatusForbidden},
		{http.MethodGet, "/api/v1/netops/firemon/options", nil, http.StatusOK},
		{http.MethodGet, "/api/v1/netops/firemon/requests", nil, http.StatusForbidden},
		{http.MethodGet, "/api/v1/netops/firewalls/options", nil, http.StatusNotFound},
		{http.MethodGet, "/api/v1/users", nil, http.StatusForbidden},
		{http.MethodGet, "/api/v1/nope", nil, http.StatusNotFound},
	}
	for _, tc := range cases {
		if got, env := bob.do(tc.method, tc.path, tc.body); got != tc.want {
			t.Errorf("bob %s %s = %d (%s), want %d", tc.method, tc.path, got, env.Reason, tc.want)
		}
	}

	rolePath := fmt.Sprintf("/api/v1/roles/%d", role.ID)
	permissionsPath := rolePath + "/permissions"
	clearGrants := map[string]any{"permissions": []string{}}
	if status, _ := bob.do(http.MethodPut, permissionsPath, clearGrants); status != http.StatusForbidden {
		t.Fatalf("operator changed role grants: %d", status)
	}
	var builtinID int64
	if err := db.Table("roles").Where("builtin = ?", true).Pluck("id", &builtinID).Error; err != nil || builtinID == 0 {
		t.Fatalf("find built-in role: %d %v", builtinID, err)
	}
	builtinPath := fmt.Sprintf("/api/v1/roles/%d/permissions", builtinID)
	if status, env := admin.do(http.MethodPut, builtinPath, clearGrants); status != http.StatusForbidden || env.Reason != "iam.builtin_role" {
		t.Fatalf("builtin grants changed: %d %s", status, env.Reason)
	}
	if status, _ := admin.do(http.MethodPut, permissionsPath, map[string]any{}); status != http.StatusBadRequest {
		t.Fatalf("missing grants: %d", status)
	}
	status, _ = admin.do(http.MethodPut, permissionsPath, clearGrants)
	if status != http.StatusOK {
		t.Fatalf("revoke: %d", status)
	}
	if status, env := admin.do(http.MethodGet, rolePath, nil); status != http.StatusOK || !strings.Contains(string(env.Data), `"name":"只读"`) {
		t.Fatalf("role metadata changed: %d %s", status, env.Data)
	}
	if got, _ := bob.do(http.MethodGet, "/api/v1/netops/circuits", nil); got != http.StatusForbidden {
		t.Fatalf("bob after revoke = %d, want 403", got)
	}
	if got, _ := bob.do(http.MethodGet, "/api/v1/netops/firemon/options", nil); got != http.StatusForbidden {
		t.Fatalf("Firemon after revoke = %d, want 403", got)
	}

	if got, _ := bob.do(http.MethodDelete, "/api/v1/session", nil); got != http.StatusOK {
		t.Fatalf("logout = %d", got)
	}
	if got, _ := bob.do(http.MethodGet, "/api/v1/me", nil); got != http.StatusUnauthorized {
		t.Fatalf("token after logout = %d, want 401", got)
	}

	status, env = admin.do(http.MethodGet, "/api/v1/audit/operations?pageSize=50", nil)
	if status != http.StatusOK || !strings.Contains(string(env.Data), "/api/v1/roles/:id/permissions") {
		t.Fatalf("operation log does not record the role change: %d %s", status, env.Data)
	}
}

// TestHTTP_ValidationNamesJSONFields checks that binding errors speak the
// client's field names and come back as 400 with a stable reason.
func TestHTTP_ValidationNamesJSONFields(t *testing.T) {
	h, _ := newApp(t)
	c := &client{t: t, h: h}
	status, env := c.do(http.MethodPost, "/api/v1/session", map[string]string{})
	if status != http.StatusBadRequest || env.Reason != "invalid_request" || !strings.Contains(env.Msg, "username") {
		t.Fatalf("empty login = %d %s %q", status, env.Reason, env.Msg)
	}
}

func TestHTTP_NetopsActivity(t *testing.T) {
	h, db := newApp(t)
	admin := &client{t: t, h: h}
	admin.login("admin", "123456")
	var aid int64
	if err := db.Table("users").Where("username = ?", "admin").Pluck("id", &aid).Error; err != nil {
		t.Fatal(err)
	}
	for _, actor := range []int64{aid, aid + 1} {
		if err := db.Exec("INSERT INTO diagnostic_runs (user_id,tool,command,status) VALUES (?, 'ping','ping','running')", actor).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Exec("UPDATE diagnostic_runs SET status='succeeded', finished_at=now()").Error; err != nil {
		t.Fatal(err)
	}
	status, env := admin.do(http.MethodGet, "/api/v1/netops/runs?kind=diagnostic", nil)
	var page struct {
		Count int
		List  []struct {
			ID     int64
			Status string
		}
	}
	if err := json.Unmarshal(env.Data, &page); err != nil || status != 200 || page.Count != 1 || len(page.List) != 1 || page.List[0].Status != "succeeded" {
		t.Fatalf("activity: %d %s", status, env.Data)
	}
	status, env = admin.do(http.MethodGet, fmt.Sprintf("/api/v1/netops/runs/diagnostic/%d", page.List[0].ID), nil)
	var detail struct{ Events []struct{ Status string } }
	if err := json.Unmarshal(env.Data, &detail); err != nil || status != 200 || len(detail.Events) != 2 || detail.Events[0].Status != "running" || detail.Events[1].Status != "succeeded" {
		t.Fatalf("timeline: %d %s", status, env.Data)
	}
	if status, _ := admin.do(http.MethodGet, fmt.Sprintf("/api/v1/netops/runs/diagnostic/%d", page.List[0].ID+1), nil); status != 404 {
		t.Fatalf("other actor run: %d", status)
	}
	status, env = admin.do(http.MethodPost, "/api/v1/netops/configurations/compare", map[string]string{"dialect": "cisco", "before": "username one secret private-value\n note old\n", "after": "username one secret private-value\n note new\n"})
	if status != 200 || strings.Contains(string(env.Data), "private-value") || !strings.Contains(string(env.Data), "note new") {
		t.Fatalf("masked comparison failed: %d", status)
	}
}

func TestHTTP_FiremonClusterUpdate(t *testing.T) {
	h, db := newApp(t)
	admin := &client{t: t, h: h}
	admin.login("admin", "123456")

	var cluster struct {
		ID, DomainID, Version int64
	}
	err := db.Raw(`INSERT INTO firemon_clusters (name, domain_id, vendor)
		SELECT 'edge', id, 'paloalto' FROM firemon_domains WHERE is_default
		RETURNING id, domain_id, version`).Scan(&cluster).Error
	if err != nil || cluster.ID == 0 {
		t.Fatalf("create cluster fixture: %+v, %v", cluster, err)
	}
	base := "/api/v1/netops/firemon/clusters/"
	if status, env := admin.do(http.MethodPut, base+"invalid", map[string]any{}); status != http.StatusBadRequest || !strings.Contains(env.Msg, "路径参数 id") {
		t.Fatalf("invalid cluster ID: %d %s", status, env.Msg)
	}

	path := fmt.Sprintf("%s%d", base, cluster.ID)
	input := map[string]any{"name": "edge-renamed", "domainId": cluster.DomainID, "version": cluster.Version}
	status, env := admin.do(http.MethodPut, path, input)
	var updated struct {
		Name    string
		Version int64
	}
	if err := json.Unmarshal(env.Data, &updated); err != nil || status != http.StatusOK || updated.Name != "edge-renamed" || updated.Version != cluster.Version+1 {
		t.Fatalf("edit cluster: %d %s (%v)", status, env.Data, err)
	}
	if bytes.Contains(env.Data, []byte(`"failover"`)) {
		t.Fatal("obsolete failover field still returned")
	}
	if status, env := admin.do(http.MethodPut, path, input); status != http.StatusConflict || env.Reason != "firemon.version_conflict" {
		t.Fatalf("stale cluster update: %d %s", status, env.Reason)
	}
}

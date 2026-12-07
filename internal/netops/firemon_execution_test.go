package netops

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/hibiken/asynq"
	"github.com/redis/go-redis/v9"

	"github.com/gatework/net-connector/terminal"

	"github.com/gatework/motor/internal/config"
	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/deploy"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/netops/firemon"
	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/database/dbtest"
	"github.com/gatework/motor/internal/platform/httpx"
)

// These two principals exercise the ordinary bearer and permission middleware.
type reviewPrincipals struct{}

func (reviewPrincipals) Policy(context.Context) (authz.Policy, error) {
	return authz.Policy{Memberships: []authz.Membership{{UserID: 17, RoleID: 1}, {UserID: 18, RoleID: 1}}, Grants: []authz.Grant{{RoleID: 1, Key: authz.All}}}, nil
}

func (reviewPrincipals) AuthVersion(context.Context, int64) (int64, bool, error) { return 1, true, nil }

// This adapter is the device boundary. The worker performs the usual FireMon
// source checks, lease, preflight, PAN-OS commit, readback and receipt writes.
type simulatedPAN struct {
	config  string
	reads   int
	commits int
}

func (*simulatedPAN) Prompt() string { return "test@lab-pa(active)>" }
func (*simulatedPAN) ReadResponse(context.Context, string) (terminal.Response, error) {
	return terminal.Response{}, nil
}
func (*simulatedPAN) Close() error                             { return nil }
func (d *simulatedPAN) Config(context.Context) (string, error) { d.reads++; return d.config, nil }
func (*simulatedPAN) ExecuteScript(context.Context, access.Script) (access.Result, error) {
	return access.Result{}, errors.New("PAN-OS needs a commit")
}
func (d *simulatedPAN) CommitScript(_ context.Context, script access.Script) (access.Result, error) {
	d.commits++
	var res access.Result
	for _, cmd := range script {
		d.config += cmd.Text + "\n"
		res.Attempts = append(res.Attempts, access.Attempt{Command: cmd.Text, Written: len(cmd.Text) + 1, Complete: true, Output: "ok"})
		res.Accepted++
	}
	return res, nil
}

func TestFiremonManagedExecutionWithReadback(t *testing.T) {
	ctx := t.Context()
	db := dbtest.New(t)
	addr := os.Getenv("MOTOR_TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("MOTOR_TEST_REDIS_ADDR is not set")
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr, DB: 14})
	t.Cleanup(func() { _ = rdb.Close() })
	queue := asynq.NewClientFromRedisClient(rdb)
	inspector := asynq.NewInspectorFromRedisClient(rdb)
	// The queue is shared across schemas. Allocate distinct IDs and remove only
	// messages enqueued by this test, including when a later assertion fails.
	for _, table := range []string{"firemon_imports", "firemon_analyses", "firemon_drafts", "deployment_targets"} {
		if err := db.Exec("SELECT setval(pg_get_serial_sequence(?, 'id'), ?)", table, time.Now().UnixMicro()).Error; err != nil {
			t.Fatal(err)
		}
	}
	guard, err := authz.NewGuard(ctx, reviewPrincipals{}, rdb, Permissions())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Firemon: config.Firemon{SnapshotDir: t.TempDir()}, Deploy: config.Deploy{Enabled: true, MaxTargets: 1, MaxScriptBytes: 65536, TargetTimeout: time.Minute}, Device: config.Device{DeviceCredentials: config.DeviceCredentials{Username: "test", Password: "simulated"}}}
	log := slog.New(slog.DiscardHandler)
	module, err := New(cfg, db, rdb, queue, guard, log)
	if err != nil {
		t.Fatal(err)
	}
	fw := device.Device{IP: "192.0.2.254", Name: "DC-FW01", Vendor: "Palo Alto Networks", Model: "PA-3220", Role: "firemon", Type: "firemon", Status: device.StatusActive, GroupSource: device.SourceAuto, ClassificationSource: device.SourceAuto, Version: 1}
	if err = db.Create(&fw).Error; err != nil {
		t.Fatal(err)
	}
	baseline, err := os.ReadFile("firemon/testdata/panos.set")
	if err != nil {
		t.Fatal(err)
	}
	fake := &simulatedPAN{config: string(baseline)}
	mux := asynq.NewServeMux()
	module.firemon.Register(mux)
	deploy.NewRunner(module.deployments, access.NewLeases(db), func(_ context.Context, target access.Target) (deploy.Session, error) {
		if target.Device.ID != fw.ID {
			return nil, errors.New("unexpected simulated target")
		}
		return fake, nil
	}, log, map[deploy.ManagedKind]deploy.CheckOperation{deploy.ManagedFiremonPolicy: module.checkFiremon}).Register(mux)
	consume := func(q, id string) {
		t.Helper()
		item, err := inspector.GetTaskInfo(q, id)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := inspector.DeleteTask(q, id); err != nil {
				t.Errorf("delete %s: %v", id, err)
			}
		})
		if item.Type == deploy.TypeTarget && item.MaxRetry != 0 {
			t.Fatalf("device write retries = %d", item.MaxRetry)
		}
		if err = mux.ProcessTask(ctx, asynq.NewTask(item.Type, item.Payload)); err != nil {
			t.Fatal(err)
		}
	}
	issuer, err := auth.NewIssuer([]byte(strings.Repeat("s", 32)), time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	engine := gin.New()
	group := engine.Group("/api/v1/netops", auth.Middleware(issuer, reviewPrincipals{}))
	module.RegisterRoutes(group)
	call := func(actor int64, method, path string, payload any, into any) {
		t.Helper()
		var body bytes.Buffer
		if payload != nil {
			if err := json.NewEncoder(&body).Encode(payload); err != nil {
				t.Fatal(err)
			}
		}
		req := httptest.NewRequestWithContext(ctx, method, "/api/v1/netops/firemon"+path, &body)
		token, err := issuer.Issue(actor, 1)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token.Value)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%s %s = %d %s", method, path, w.Code, w.Body)
		}
		var envelope struct {
			Code int
			Data json.RawMessage
		}
		if err = json.Unmarshal(w.Body.Bytes(), &envelope); err != nil || envelope.Code != 200 {
			t.Fatalf("response: %s %v", w.Body, err)
		}
		if into != nil {
			if err = json.Unmarshal(envelope.Data, into); err != nil {
				t.Fatal(err)
			}
		}
	}
	var instance firemon.Instance
	call(17, "POST", "/instances", firemon.InstanceInput{DeviceID: fw.ID}, &instance)
	var imported firemon.Import
	call(17, "POST", fmt.Sprintf("/instances/%d/imports", instance.ID), firemon.ImportInput{RequestKey: "6f1c7c7e-3b7e-4d55-9a37-0f0a2c1b1a01", Text: string(baseline), Complete: true}, &imported)
	consume("default", fmt.Sprintf("firemon-import-%d", imported.ID))
	var request firemon.Request
	call(17, "POST", "/requests", firemon.RequestInput{Title: "Console access", Rows: []firemon.Row{{Key: "ssh", Source: "192.0.2.10", Destination: "198.51.100.30", Service: "tcp/22"}}}, &request)
	var analysis firemon.Analysis
	call(17, "POST", fmt.Sprintf("/requests/%d/analyses", request.ID), firemon.AnalysisInput{Version: request.Version, RequestKey: "6f1c7c7e-3b7e-4d55-9a37-0f0a2c1b1a02"}, &analysis)
	consume("analysis", fmt.Sprintf("firemon-analyze-%d", analysis.ID))
	var draft firemon.DraftView
	call(17, "POST", "/drafts", firemon.DraftInput{Title: "Allow SSH", AnalysisID: analysis.ID, RowKeys: []string{"ssh"}, RequestKey: "6f1c7c7e-3b7e-4d55-9a37-0f0a2c1b1a03"}, &draft)
	consume("analysis", fmt.Sprintf("firemon-design-%d-v%d", draft.ID, draft.Version))
	call(17, "GET", fmt.Sprintf("/drafts/%d", draft.ID), nil, &draft)
	var deployment deploy.Deployment
	call(17, "POST", fmt.Sprintf("/drafts/%d/deployments", draft.ID), map[string]any{"title": "Allow SSH to backend", "version": draft.Version, "instanceId": instance.ID, "requestKey": "6f1c7c7e-3b7e-4d55-9a37-0f0a2c1b1a04"}, &deployment)
	path := fmt.Sprintf("/deployments/%d", deployment.ID)
	call(18, "PUT", path+"/approval", deploy.Approval{Version: deployment.Version, WindowStart: time.Now().Add(-time.Minute), WindowEnd: time.Now().Add(time.Hour)}, &deployment)
	call(18, "POST", path+"/execute", httpx.Version{Version: deployment.Version}, nil)
	var detail deploy.Detail
	call(18, "GET", path, nil, &detail)
	if len(detail.Targets) != 1 {
		t.Fatalf("targets = %+v", detail.Targets)
	}
	target := detail.Targets[0]
	consume("critical", fmt.Sprintf("deploy-target-%d", target.ID))
	call(18, "GET", path, nil, &detail)
	var receipt deploy.TargetDetail
	call(18, "GET", fmt.Sprintf("%s/targets/%d", path, target.ID), nil, &receipt)
	if detail.Status != deploy.StatusSucceeded || detail.SucceededCount != 1 || !receipt.Attempted || len(receipt.Receipts) != target.CommandCount ||
		receipt.CompletedSteps != target.CommandCount || target.CommandCount == 0 || fake.commits != 1 || fake.reads != 2 {
		t.Fatalf("deployment=%s, receipts=%d/%d, committed=%d, configuration reads=%d, failure=%s", detail.Status, len(receipt.Receipts), target.CommandCount, fake.commits, fake.reads, receipt.ErrorCode)
	}
	for _, step := range receipt.Receipts {
		if !step.Complete || step.Output != "ok" {
			t.Fatalf("incomplete receipt %+v", step)
		}
	}
}

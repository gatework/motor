package deploy_test

import (
	"context"
	"errors"

	"log/slog"

	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/deploy"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/database/dbtest"
)

type resolver struct{ db *gorm.DB }

func (r resolver) Resolve(ctx context.Context, id int64, _ access.Mode) (access.Target, error) {
	d, err := device.NewService(r.db).Get(ctx, id)
	if err != nil {
		return access.Target{}, err
	}
	return access.Target{Device: d, Profile: "huawei"}, nil
}

type session struct {
	runErr, closeErr error
	result           access.Result
	executed, closed *bool
}

func (s session) ExecuteScript(context.Context, access.Script) (access.Result, error) {
	if s.executed != nil {
		*s.executed = true
	}
	return s.result, s.runErr
}

func (s session) Close() error {
	if s.closed != nil {
		*s.closed = true
	}
	return s.closeErr
}

func terminalResult(t *testing.T, body, reject string) (access.Result, error) {
	t.Helper()
	script, err := access.ParseScript(body)
	if err != nil {
		return access.Result{}, err
	}
	var res access.Result
	for _, cmd := range script {
		res.Attempts = append(res.Attempts, access.Attempt{Command: cmd.Text, Complete: true, Written: len(cmd.Text) + 1})
		if cmd.Text == reject {
			return res, errors.New("command rejected")
		}
		res.Accepted++
	}
	return res, nil
}

type fixture struct {
	db     *gorm.DB
	svc    *deploy.Service
	leases *access.Leases
	dev    device.Device
}

func setup(t *testing.T) fixture {
	t.Helper()
	db := dbtest.New(t)
	d := device.Device{IP: "10.9.0.1", Name: "SW1", Vendor: "huawei", Status: device.StatusActive,
		GroupSource: device.SourceAuto, ClassificationSource: device.SourceAuto, Version: 1}
	if err := db.Create(&d).Error; err != nil {
		t.Fatal(err)
	}
	svc := deploy.NewService(db, nil, nil, resolver{db: db}, deploy.Config{
		Enabled: true, TargetTimeout: time.Minute, MaxTargets: 10, MaxScriptBytes: 1024,
	})
	return fixture{db: db, svc: svc, leases: access.NewLeases(db), dev: d}
}

func (f fixture) queue(t *testing.T, key string) deploy.Target {
	t.Helper()
	d, err := f.svc.Create(t.Context(), 1, deploy.Input{
		RequestKey: key, Title: "vlan 10",
		Targets: []deploy.TargetInput{{DeviceID: f.dev.ID, Script: "system-view\nvlan 10\n"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Approve(t.Context(), 2, d.ID, deploy.Approval{Version: d.Version, WindowStart: time.Now().Add(-time.Minute), WindowEnd: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&deploy.Deployment{}).Where("id = ?", d.ID).Update("status", deploy.StatusQueued).Error; err != nil {
		t.Fatal(err)
	}
	var tg deploy.Target
	if err := f.db.Take(&tg, "deployment_id = ?", d.ID).Error; err != nil {
		t.Fatal(err)
	}
	return tg
}

func (f fixture) run(t *testing.T, tg deploy.Target, s session, dialErr error) (deploy.Target, deploy.Deployment) {
	t.Helper()
	dial := func(context.Context, access.Target) (deploy.Session, error) {
		if dialErr != nil {
			return nil, dialErr
		}
		return s, nil
	}
	r := deploy.NewRunner(f.svc, f.leases, dial, slog.New(slog.DiscardHandler), nil)
	if err := r.RunTarget(t.Context(), tg.ID); err != nil {
		t.Fatal(err)
	}
	var got deploy.Target
	var d deploy.Deployment
	if err := f.db.Take(&got, tg.ID).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Take(&d, tg.DeploymentID).Error; err != nil {
		t.Fatal(err)
	}
	return got, d
}

func TestRunner_Outcomes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		sess       session
		dialErr    error
		want       deploy.TargetStatus
		wantDeploy deploy.Status
		quarantine bool
	}{
		{"success", session{}, nil, deploy.TargetSucceeded, deploy.StatusSucceeded, false},
		{"connect fails before any write", session{}, errors.New("refused"), deploy.TargetFailed, deploy.StatusFailed, false},
		{"script fails with nothing written", session{runErr: errors.New("prompt")}, nil, deploy.TargetFailed, deploy.StatusFailed, false},
		{"close fails after the write", session{closeErr: errors.New("eof")}, nil, deploy.TargetUncertain, deploy.StatusUncertain, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := setup(t)
			tg := f.queue(t, "8a9a4c1e-6f7b-4c2d-9e1a-0b2c3d4e5f60")
			if tt.dialErr == nil && tt.sess.runErr == nil {
				var err error
				tt.sess.result, err = terminalResult(t, tg.Script, "")
				if err != nil {
					t.Fatal(err)
				}
			}
			got, d := f.run(t, tg, tt.sess, tt.dialErr)
			if tt.want == deploy.TargetSucceeded && got.CompletedSteps != tg.CommandCount {
				t.Fatalf("confirmed steps = %d, want %d", got.CompletedSteps, tg.CommandCount)
			}
			if got.Status != tt.want || d.Status != tt.wantDeploy {
				t.Fatalf("target %s (%s), deployment %s; want %s, %s", got.Status, got.ErrorCode, d.Status, tt.want, tt.wantDeploy)
			}
			err := f.leases.Acquire(t.Context(), f.dev.ID, "probe", time.Minute)
			if tt.quarantine && !errors.Is(err, access.ErrQuarantined) {
				t.Fatalf("device after uncertain outcome: Acquire() = %v, want ErrQuarantined", err)
			}
			if !tt.quarantine && err != nil {
				t.Fatalf("device after %s: Acquire() = %v, want free", tt.name, err)
			}
		})
	}
}

func TestService_CreateIsIdempotent(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	in := deploy.Input{
		RequestKey: "0d3c1b5e-2a4f-4e6b-8c7d-1e2f3a4b5c6d", Title: "ntp",
		Targets: []deploy.TargetInput{{DeviceID: f.dev.ID, Script: "ntp server 10.0.0.1"}},
	}
	a, err := f.svc.Create(ctx, 1, in)
	if err != nil {
		t.Fatal(err)
	}
	b, err := f.svc.Create(ctx, 1, in)
	if err != nil || b.ID != a.ID {
		t.Fatalf("repeat Create() = %d, %v; want %d", b.ID, err, a.ID)
	}
	in.Title = "changed"
	if _, err := f.svc.Create(ctx, 1, in); !errors.Is(err, deploy.ErrKeyReused) {
		t.Fatalf("Create() with reused key = %v", err)
	}
	wrong := "cisco_ios"
	in.RequestKey, in.Targets[0].ExpectedProfile = "1d3c1b5e-2a4f-4e6b-8c7d-1e2f3a4b5c6d", &wrong
	if _, err := f.svc.Create(ctx, 1, in); !errors.Is(err, deploy.ErrProfileMismatch) {
		t.Fatalf("Create() with stale profile = %v", err)
	}
	in.Targets[0].ExpectedProfile, in.Targets[0].Script = nil, "# only a comment"
	if _, err := f.svc.Create(ctx, 1, in); !errors.Is(err, deploy.ErrScript) {
		t.Fatalf("Create() with empty script = %v", err)
	}
}

func TestService_CancelPending(t *testing.T) {
	t.Parallel()
	f := setup(t)
	tg := f.queue(t, "2d3c1b5e-2a4f-4e6b-8c7d-1e2f3a4b5c6d")
	if err := f.svc.Cancel(t.Context(), 1, tg.DeploymentID); err != nil {
		t.Fatal(err)
	}
	got, d := f.run(t, tg, session{}, nil)
	if got.Status != deploy.TargetCancelled || d.Status != deploy.StatusCancelled {
		t.Fatalf("after cancel: target %s, deployment %s", got.Status, d.Status)
	}
}

func TestRunner_CancelDuringDial(t *testing.T) {
	t.Parallel()
	f := setup(t)
	tg := f.queue(t, "1a9a4c1e-6f7b-4c2d-9e1a-0b2c3d4e5f60")
	var executed, closed bool
	dial := func(ctx context.Context, _ access.Target) (deploy.Session, error) {
		if err := f.svc.Cancel(ctx, 1, tg.DeploymentID); err != nil {
			t.Fatal(err)
		}
		return session{executed: &executed, closed: &closed}, nil
	}
	r := deploy.NewRunner(f.svc, f.leases, dial, slog.New(slog.DiscardHandler), nil)
	if err := r.RunTarget(t.Context(), tg.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Take(&tg, tg.ID).Error; err != nil {
		t.Fatal(err)
	}
	if executed || !closed || tg.Attempted || tg.Status != deploy.TargetCancelled {
		t.Fatalf("executed=%t closed=%t attempted=%t status=%s", executed, closed, tg.Attempted, tg.Status)
	}
}

func TestRunner_UnrecordedReceiptsQuarantine(t *testing.T) {
	t.Parallel()
	f := setup(t)
	tg := f.queue(t, "1a9a4c1e-6f7b-4c2d-9e1a-0b2c3d4e5f60")
	if err := f.db.Exec("ALTER TABLE deployment_receipts ADD CHECK (false)").Error; err != nil {
		t.Fatal(err)
	}
	result, err := terminalResult(t, tg.Script, "")
	if err != nil {
		t.Fatal(err)
	}
	got, d := f.run(t, tg, session{result: result}, nil)
	if !got.Attempted || got.CompletedSteps != 0 || got.ErrorCode != "receipts_not_recorded" || got.Status != deploy.TargetUncertain || d.Status != deploy.StatusUncertain {
		t.Fatalf("target attempted=%t steps=%d code=%s status=%s deployment=%s", got.Attempted, got.CompletedSteps, got.ErrorCode, got.Status, d.Status)
	}
	if err := f.leases.Acquire(t.Context(), f.dev.ID, "probe", time.Minute); !errors.Is(err, access.ErrQuarantined) {
		t.Fatalf("Acquire() = %v, want ErrQuarantined", err)
	}
}

func TestRunner_UnrecordedTerminalOutcomeQuarantines(t *testing.T) {
	t.Parallel()
	f := setup(t)
	tg := f.queue(t, "d34c48b5-0215-42d8-b43d-e05128d85ebf")
	if err := f.db.Exec("ALTER TABLE deployment_targets ADD CHECK (status <> 'succeeded')").Error; err != nil {
		t.Fatal(err)
	}
	result, err := terminalResult(t, tg.Script, "")
	if err != nil {
		t.Fatal(err)
	}
	writes := 0
	r := deploy.NewRunner(f.svc, f.leases, func(context.Context, access.Target) (deploy.Session, error) {
		writes++
		return session{result: result}, nil
	}, slog.New(slog.DiscardHandler), nil)
	if err := r.RunTarget(t.Context(), tg.ID); err == nil {
		t.Fatal("terminal commit failure was not reported")
	}
	if err := f.db.Take(&tg, tg.ID).Error; err != nil {
		t.Fatal(err)
	}
	if tg.Status != deploy.TargetUncertain || tg.ErrorCode != "outcome_not_recorded" || !tg.Attempted {
		t.Fatalf("target = %+v", tg)
	}
	if err := f.leases.Acquire(t.Context(), tg.DeviceID, "probe", time.Minute); !errors.Is(err, access.ErrQuarantined) {
		t.Fatalf("lease after failed terminal write = %v", err)
	}
	if err := r.RunTarget(t.Context(), tg.ID); err != nil || writes != 1 {
		t.Fatalf("redelivery: opens=%d, err=%v", writes, err)
	}
}

func TestRunner_LostLeaseDuringDial(t *testing.T) {
	t.Parallel()
	f := setup(t)
	tg := f.queue(t, "1a9a4c1e-6f7b-4c2d-9e1a-0b2c3d4e5f60")
	var executed, closed bool
	dial := func(ctx context.Context, _ access.Target) (deploy.Session, error) {
		if err := f.db.Model(&access.Lease{}).Where("device_id = ?", f.dev.ID).Update("expires_at", time.Now().Add(-time.Minute)).Error; err != nil {
			t.Fatal(err)
		}
		if n, err := f.leases.Sweep(ctx); err != nil || n != 1 {
			t.Fatalf("Sweep() = %d, %v", n, err)
		}
		return session{executed: &executed, closed: &closed}, nil
	}
	r := deploy.NewRunner(f.svc, f.leases, dial, slog.New(slog.DiscardHandler), nil)
	if err := r.RunTarget(t.Context(), tg.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Take(&tg, tg.ID).Error; err != nil {
		t.Fatal(err)
	}
	if executed || !closed || tg.Attempted || tg.Status != deploy.TargetFailed {
		t.Fatalf("executed=%t closed=%t attempted=%t status=%s", executed, closed, tg.Attempted, tg.Status)
	}
	if err := f.leases.Acquire(t.Context(), f.dev.ID, "probe", time.Minute); !errors.Is(err, access.ErrQuarantined) {
		t.Fatalf("Acquire() = %v, want ErrQuarantined", err)
	}
}

func TestRunner_RejectedPromptDoesNotAdvanceProgress(t *testing.T) {
	t.Parallel()
	f := setup(t)
	tg := f.queue(t, "1a9a4c1e-6f7b-4c2d-9e1a-0b2c3d4e5f60")
	result, err := terminalResult(t, tg.Script, "vlan 10")
	if err == nil {
		t.Fatal("expected a rejected command")
	}
	got, _ := f.run(t, tg, session{result: result, runErr: err}, nil)
	var receipts []deploy.Receipt
	if err := f.db.Where("target_id = ?", tg.ID).Order("step").Find(&receipts).Error; err != nil {
		t.Fatal(err)
	}
	if len(receipts) != 2 || !receipts[1].Complete || got.CompletedSteps != 1 || got.Status != deploy.TargetUncertain {
		t.Fatalf("receipts=%d accepted=%d status=%s", len(receipts), got.CompletedSteps, got.Status)
	}
}

func TestApproval_RevisionAndWindow(t *testing.T) {
	f := setup(t)
	in := deploy.Input{RequestKey: "approval-test", Title: "review", Targets: []deploy.TargetInput{{DeviceID: f.dev.ID, Script: "vlan 100"}}}
	ctx := t.Context()
	d, err := f.svc.Create(ctx, 1, in)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Execute(ctx, 1, d.ID, d.Version); err == nil {
		t.Fatal("unapproved execution")
	}
	in.Version = d.Version
	d, err = f.svc.Update(ctx, 2, d.ID, in)
	if err != nil {
		t.Fatal(err)
	}
	a := deploy.Approval{Version: d.Version, WindowStart: time.Now().Add(time.Hour), WindowEnd: time.Now().Add(2 * time.Hour)}
	for _, actor := range []int64{1, 2} {
		if _, err := f.svc.Approve(ctx, actor, d.ID, a); err == nil {
			t.Fatalf("self approval by %d", actor)
		}
	}
	d, err = f.svc.Approve(ctx, 3, d.ID, a)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Execute(ctx, 2, d.ID, d.Version); err == nil {
		t.Fatal("execution before window")
	}
	if _, err := f.svc.Approve(ctx, 4, d.ID, a); !errors.Is(err, deploy.ErrConflict) {
		t.Fatalf("stale approval: %v", err)
	}
	in.Version = d.Version
	revised, err := f.svc.Update(ctx, 2, d.ID, in)
	if err != nil || revised.ApprovedBy != nil || revised.WindowStart != nil {
		t.Fatalf("editing approved revision: %+v, %v", revised, err)
	}
}

func TestManagedRetryNeedsUnattemptedTargetAndNoWriteReceipt(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	managed := deploy.ManagedPlan{Kind: deploy.ManagedFiremonPolicy, DeviceID: f.dev.ID, Profile: "huawei", SourceID: 12, SourceVersion: 1, Commands: []string{"display version"}, Parameters: []byte(`{"instanceId":12}`)}
	d, err := f.svc.CreateManaged(ctx, 2, "managed-retry-evidence", "checked", managed)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&deploy.Deployment{}).Where("id=?", d.ID).Update("status", deploy.StatusFailed).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&deploy.Target{}).Where("deployment_id=?", d.ID).Updates(map[string]any{"status": deploy.TargetFailed, "attempted": false}).Error; err != nil {
		t.Fatal(err)
	}
	original, err := f.svc.RetryCandidate(ctx, 2, d.ID, d.Version)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.svc.RetryCandidate(ctx, 3, d.ID, d.Version); !errors.Is(err, deploy.ErrNotFound) {
		t.Fatalf("foreign retry: %v", err)
	}
	if _, err = f.svc.RetryCandidate(ctx, 2, d.ID, d.Version+1); !errors.Is(err, deploy.ErrConflict) {
		t.Fatalf("stale retry: %v", err)
	}
	if err = f.db.Create(&deploy.Receipt{TargetID: original.Targets[0].ID, Step: 1, Command: "display version", Written: 1}).Error; err != nil {
		t.Fatal(err)
	}
	if _, err = f.svc.RetryCandidate(ctx, 2, d.ID, d.Version); !errors.Is(err, deploy.ErrNothingToRetry) {
		t.Fatalf("recorded write retry: %v", err)
	}
}

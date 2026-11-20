package deploy_test

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/gatework/net-connector/connector"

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
}

func (s session) ExecuteScript(context.Context, connector.Script, connector.ExecuteOptions) (connector.Result, error) {
	return connector.Result{}, s.runErr
}

func (s session) Close() error { return s.closeErr }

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
	r := deploy.NewRunner(f.svc, f.leases, dial, slog.New(slog.DiscardHandler))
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
			got, d := f.run(t, f.queue(t, "8a9a4c1e-6f7b-4c2d-9e1a-0b2c3d4e5f60"), tt.sess, tt.dialErr)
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

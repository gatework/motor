package access_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/database/dbtest"
	"github.com/gatework/motor/internal/platform/page"
)

func newDevice(t *testing.T, db *gorm.DB, ip string, status device.Status) device.Device {
	t.Helper()
	d := device.Device{IP: ip, Name: "SZX9-CSW01", Vendor: "huawei", OS: "VRP", Status: status,
		GroupSource: device.SourceAuto, ClassificationSource: device.SourceAuto, Version: 1}
	if err := db.Create(&d).Error; err != nil {
		t.Fatal(err)
	}
	return d
}

func TestLeases_Lifecycle(t *testing.T) {
	t.Parallel()
	db := dbtest.New(t)
	ctx := t.Context()
	d := newDevice(t, db, "10.0.0.1", device.StatusActive)
	l := access.NewLeases(db)

	if err := l.Acquire(ctx, d.ID, "deploy.target:1", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := l.Acquire(ctx, d.ID, "fabric.collection:2", time.Minute); !errors.Is(err, access.ErrDeviceBusy) {
		t.Fatalf("second Acquire() = %v, want ErrDeviceBusy", err)
	}
	if err := l.Release(ctx, d.ID, "fabric.collection:2", access.OutcomeKnown, ""); !errors.Is(err, access.ErrLeaseLost) {
		t.Fatalf("Release() by a non-holder = %v, want ErrLeaseLost", err)
	}
	if err := l.Release(ctx, d.ID, "deploy.target:1", access.OutcomeUncertain, "write_unconfirmed"); err != nil {
		t.Fatal(err)
	}
	if err := l.Acquire(ctx, d.ID, "deploy.target:3", time.Minute); !errors.Is(err, access.ErrQuarantined) {
		t.Fatalf("Acquire() on quarantine = %v, want ErrQuarantined", err)
	}
	h, err := l.History(ctx, d.ID, page.Query{})
	if err != nil || h.Lease == nil || h.Lease.OccurrenceID == "" {
		t.Fatalf("lease history = %+v, %v", h, err)
	}
	review := access.ReleaseInput{OccurrenceID: h.Lease.OccurrenceID, Reason: "confirmed running configuration"}
	if _, err := l.ClearQuarantine(ctx, 7, d.ID, access.ReleaseInput{OccurrenceID: review.OccurrenceID, Reason: "   "}); err == nil {
		t.Fatal("accepted an empty verification")
	}
	receipt, err := l.ClearQuarantine(ctx, 7, d.ID, review)
	if err != nil || receipt.ReleasedBy != 7 || receipt.QuarantineReason != "write_unconfirmed" || receipt.Reason != review.Reason {
		t.Fatalf("quarantine receipt = %+v, %v", receipt, err)
	}
	if err := l.Acquire(ctx, d.ID, "deploy.target:1", time.Minute); err != nil {
		t.Fatalf("Acquire() after clearing = %v", err)
	}
	if err := l.Release(ctx, d.ID, "deploy.target:1", access.OutcomeUncertain, "worker_lost"); err != nil {
		t.Fatal(err)
	}
	if _, err := l.ClearQuarantine(ctx, 7, d.ID, review); !errors.Is(err, access.ErrQuarantineChanged) {
		t.Fatalf("old release = %v", err)
	}
	h, err = l.History(ctx, d.ID, page.Query{})
	if err != nil || h.Lease == nil || h.Lease.Holder != "deploy.target:1" || h.Lease.State != access.LeaseQuarantined || h.Releases.Count != 1 || h.Releases.List[0].ID != receipt.ID {
		t.Fatalf("new quarantine and prior receipt = %+v, %v", h, err)
	}
}

func TestLeases_SweepQuarantinesExpired(t *testing.T) {
	t.Parallel()
	db := dbtest.New(t)
	ctx := t.Context()
	d := newDevice(t, db, "10.0.0.2", device.StatusActive)
	l := access.NewLeases(db)
	if err := l.Acquire(ctx, d.ID, "wireless.collection:1", -time.Second); err != nil {
		t.Fatal(err)
	}
	if err := l.LockFabric(ctx, 7, "fabric.change:1", -time.Second); err != nil {
		t.Fatal(err)
	}
	n, err := l.Sweep(ctx)
	if err != nil || n != 1 {
		t.Fatalf("Sweep() = %d, %v", n, err)
	}
	if err := l.Release(ctx, d.ID, "wireless.collection:1", access.OutcomeKnown, ""); !errors.Is(err, access.ErrLeaseLost) {
		t.Fatalf("Release() after sweep = %v, want ErrLeaseLost", err)
	}
	if err := l.LockFabric(ctx, 7, "fabric.change:2", time.Minute); err != nil {
		t.Fatalf("LockFabric() after sweep = %v", err)
	}
	if err := l.LockFabric(ctx, 7, "fabric.change:3", time.Minute); !errors.Is(err, access.ErrFabricBusy) {
		t.Fatalf("LockFabric() while held = %v, want ErrFabricBusy", err)
	}
}

func TestConnections_Readiness(t *testing.T) {
	t.Parallel()
	db := dbtest.New(t)
	ctx := t.Context()
	devices := device.NewService(db)
	cfg := access.Config{Default: access.Credentials{Username: "ops", Password: "secret"}}
	c := access.NewConnections(db, devices, cfg)

	pending := newDevice(t, db, "10.0.0.3", device.StatusPending)
	got, err := c.Effective(ctx, pending.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Profile != "huawei" || got.ProfileSource != "inferred" || !got.ReadReady || got.WriteReady || got.Reason != "" || got.WriteReason != access.ReasonDevicePending {
		t.Fatalf("pending huawei = %+v", got)
	}
	if _, err := c.Resolve(ctx, pending.ID, access.ModeWrite); !errors.Is(err, access.ErrNotReady) || !strings.Contains(err.Error(), access.ReasonDevicePending) {
		t.Fatalf("Resolve(write, pending) = %v, want ErrNotReady", err)
	}
	if _, err := c.Set(ctx, 1, pending.ID, access.ConnectionInput{Profile: "nope", Protocol: "ssh"}); !errors.Is(err, access.ErrUnknownProfile) {
		t.Fatalf("Set(unknown profile) = %v", err)
	}
	set, err := c.Set(ctx, 1, pending.ID, access.ConnectionInput{Profile: "h3c", Protocol: "telnet", Port: 2323})
	if err != nil || set.Profile != "h3c" || set.ProfileSource != "manual" || set.Version != 1 {
		t.Fatalf("Set() = %+v, %v", set, err)
	}
	if _, err := c.Set(ctx, 1, pending.ID, access.ConnectionInput{Profile: "h3c", Protocol: "ssh"}); !errors.Is(err, access.ErrConnectionStale) {
		t.Fatalf("Set(version 0 again) = %v, want ErrConnectionStale", err)
	}

	noCreds := access.NewConnections(db, devices, access.Config{})
	got, err = noCreds.Effective(ctx, pending.ID)
	if err != nil || got.Reason != access.ReasonCredentialsMissing || got.WriteReason != got.Reason {
		t.Fatalf("without credentials = %+v, %v", got, err)
	}
	if _, err := devices.Update(ctx, 1, pending.ID, device.Update{Version: pending.Version,
		GroupSource: device.SourceAuto, ClassificationSource: device.SourceAuto, Status: device.StatusActive}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Resolve(ctx, pending.ID, access.ModeWrite); err != nil {
		t.Fatalf("Resolve(write, activated) = %v", err)
	}
}

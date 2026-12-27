package fabric_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"testing"
	"time"

	fabricdevice "github.com/gatework/fabric/device"
	"github.com/gatework/fabric/observation"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/netops/fabric"
)

func checkCoverage(t *testing.T, f fixture, fabricID, id int64, want string) {
	t.Helper()
	nodes, err := f.svc.Nodes(t.Context(), fabricID)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		if n.DeviceID == id {
			if n.Coverage["configuration"] != want || want == "missing" && (n.ObservedAt != nil || len(n.Counts) != 0) {
				t.Fatalf("node %+v, want configuration %q", n, want)
			}
			return
		}
	}
	t.Fatalf("missing device %d", id)
}

func TestChangeInvalidatesEvidenceUntilRefresh(t *testing.T) {
	t.Parallel()
	f := setupOwned(t, true)
	ctx := t.Context()
	id := queueBatch(t, f)
	narrow, err := f.svc.RequestCollection(ctx, 1, f.fabric.ID, fabric.CollectionInput{Mode: fabric.ModeRuntime, RequestKey: "d3ca2f7d-7451-489b-8d71-bb15f9a16864"})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"SZX9-LEF02", "SZX9-LEF03"} {
		f.net.writes[f.leaf[name].IP] = func(string) string { return fabric.LeafConfig(name, gateway, true) }
	}
	if got := runBatch(t, f, id); got.Status != fabric.ChangeSucceeded {
		t.Fatalf("expected write success: %s, %s", got.Status, got.Targets[0].ErrorCode)
	}
	first := f.leaf["SZX9-LEF02"]
	checkCoverage(t, f, f.fabric.ID, first.ID, "missing")
	checkCoverage(t, f, f.fabric.ID, f.leaf["SZX9-LEF01"].ID, "complete")
	if err := f.runner.RunCollection(ctx, narrow.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.runner.RunRecover(ctx); err != nil {
		t.Fatal(err)
	}
	var refresh fabric.Collection
	if err := f.db.Where("trigger = ? AND mode = ?", fabric.TriggerChange, fabric.ModeAll).Take(&refresh).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.runner.RunCollection(ctx, refresh.ID); err != nil {
		t.Fatal(err)
	}
	checkCoverage(t, f, f.fabric.ID, first.ID, "complete")
	var remaining int64
	if err := f.db.Table("fabric_refreshes").Where("pending").Count(&remaining).Error; err != nil || remaining != 0 {
		t.Fatalf("fresh health evidence did not satisfy refresh: %d, %v", remaining, err)
	}
}

func TestCollection_AssignmentRoundTrip(t *testing.T) {
	t.Parallel()
	f := setup(t, false)
	ctx := t.Context()
	first := f.collect(t, "031ed7b9-213f-4673-93e0-d40134364be5")
	id := first.Targets[0].DeviceID
	other, err := f.svc.Create(ctx, 1, fabric.Input{Code: "OTHER", Name: "Other", RuntimeMinutes: 5, ConfigMinutes: 30})
	if err != nil {
		t.Fatal(err)
	}
	pin := func(version, fabricID int64) fabric.MemberView {
		t.Helper()
		out, err := f.svc.SetMember(ctx, 1, id, fabric.MemberInput{Version: version, Source: fabric.SourceManual, FabricID: &fabricID})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	same := pin(1, f.fabric.ID)
	if same.Generation == 0 || same.Generation != first.Targets[0].MemberGeneration {
		t.Fatal("a manual pin to the same fabric invalidated evidence")
	}
	checkCoverage(t, f, f.fabric.ID, id, "complete")
	queued, err := f.svc.RequestCollection(ctx, 1, f.fabric.ID, fabric.CollectionInput{RequestKey: "8e40fd50-557b-43f8-822b-018eaa9ab334", Mode: fabric.ModeConfiguration})
	if err != nil {
		t.Fatal(err)
	}
	away := pin(same.Version, other.ID)
	checkCoverage(t, f, other.ID, id, "missing")
	back := pin(away.Version, f.fabric.ID)
	if back.Generation <= away.Generation || away.Generation <= same.Generation {
		t.Fatal("assignment reused a previous generation")
	}
	checkCoverage(t, f, f.fabric.ID, id, "missing")
	if err := f.runner.RunCollection(ctx, queued.ID); err != nil {
		t.Fatal(err)
	}
	got, err := f.svc.Collection(ctx, queued.ID)
	if err != nil || got.FailedCount != 1 || got.Targets[0].ErrorCode != "scope_changed" {
		t.Fatalf("queued result %+v, %v", got, err)
	}
	checkCoverage(t, f, f.fabric.ID, id, "missing")
	f.collect(t, "85b299d5-7a17-4148-8e60-758cb3486e70")
	checkCoverage(t, f, f.fabric.ID, id, "complete")
}

func TestCollection_FailedAttemptRetainsSameScopeOnly(t *testing.T) {
	t.Parallel()
	f := setup(t, false)
	ctx := t.Context()
	first := f.collect(t, "b88d9553-d46b-4134-9ad1-d7ef75fbfdc3")
	id := first.Targets[0].DeviceID
	if err := f.leases.Acquire(ctx, id, "busy", time.Minute); err != nil {
		t.Fatal(err)
	}
	second := f.collect(t, "6b0f25b1-22ab-4f85-b5d6-20c0350f5680")
	checkCoverage(t, f, f.fabric.ID, id, "partial")
	var row fabric.Observation
	if err := f.db.Take(&row, "device_id = ?", id).Error; err != nil {
		t.Fatal(err)
	}
	if row.CollectionID == nil || *row.CollectionID != first.ID || row.AttemptCollectionID == nil || *row.AttemptCollectionID != second.ID ||
		row.AttemptStatus != "failed" || row.Status != "complete" {
		t.Fatalf("lost provenance after busy device: %+v", row)
	}
	if err := f.db.Model(&device.Device{}).Where("id = ?", id).Update("identity_conflict", true).Error; err != nil {
		t.Fatal(err)
	}
	checkCoverage(t, f, f.fabric.ID, id, "missing")
	if err := f.db.Model(&device.Device{}).Where("id = ?", id).Updates(map[string]any{"identity_generation": 2, "identity_conflict": false}).Error; err != nil {
		t.Fatal(err)
	}
	checkCoverage(t, f, f.fabric.ID, id, "missing")
	f.collect(t, "68024cd5-b120-4437-a15e-83b42cab7f22")
	checkCoverage(t, f, f.fabric.ID, id, "failed")
	var count int64
	err := f.db.Table("fabric_observation_attempts").Where("device_id = ?", id).Count(&count).Error
	if err != nil || count != 3 {
		t.Fatalf("recorded %d attempts, %v", count, err)
	}
}

func TestCollection_ScopeRecheckedAtPublish(t *testing.T) {
	t.Parallel()
	f := setup(t, false)
	ctx := t.Context()
	id := f.leaf["SZX9-LEF01"].ID
	dial := func(ctx context.Context, target access.Target, run func(context.Context, fabric.Conversation) error) error {
		if err := f.net.dial(ctx, target, run); err != nil {
			return err
		}
		if target.Device.ID == id {
			return f.db.WithContext(ctx).Model(&device.Device{}).Where("id = ?", id).Update("identity_generation", 2).Error
		}
		return nil
	}
	f.runner = fabric.NewRunner(f.svc, f.leases, dial, slog.New(slog.DiscardHandler))
	got := f.collect(t, "020666cf-d978-4254-9925-0917fd31325e")
	if got.FailedCount != 1 || got.Targets[0].ErrorCode != "scope_changed" || len(got.Targets[0].Capacity) != 0 {
		t.Fatalf("stale publication %+v", got)
	}
	checkCoverage(t, f, f.fabric.ID, id, "missing")
	history, err := f.svc.Assessments(ctx, f.fabric.ID, fabric.Filter{}.Query)
	if err != nil || history.Count != 1 || history.List[0].ObservedCount != 2 || history.List[0].Complete {
		t.Fatalf("incomplete inventory not reported %+v/%v", history, err)
	}
	var skipped []struct{ DeviceID int64 }
	if err := json.Unmarshal(history.List[0].Skipped, &skipped); err != nil {
		t.Fatal(err)
	}
	seen := map[int64]bool{}
	for _, sr := range skipped {
		seen[sr.DeviceID] = true
	}
	for _, d := range f.leaf {
		if !seen[d.ID] {
			t.Errorf("missing per-device skipped rules for %d", d.ID)
		}
	}
}

func TestRuntimeFixtures(t *testing.T) {
	t.Parallel()
	sw := &fabricdevice.Switch{}
	for _, dim := range []evidence.Dimension{fabricdevice.DimNVEPeers, fabricdevice.DimNVEVNIs, fabricdevice.DimInterfaces,
		fabricdevice.DimBGP, fabricdevice.DimOSPF, fabricdevice.DimVPC, fabricdevice.DimPortChannels} {
		probe, err := observation.Probe(sw, dim)
		if err != nil {
			t.Fatal(err)
		}
		if err := observation.Record(t.Context(), sw, dim, healthyRuntime[probe]); err != nil || !sw.Has(dim) {
			t.Errorf("fixture %q: %v, %v", probe, err, sw.Issues[dim])
		}
	}
}

func TestBatchRejectsReassignedSource(t *testing.T) {
	t.Parallel()
	f := setupOwned(t, true)
	change := queueBatch(t, f)
	id := f.leaf["SZX9-LEF01"].ID
	a, err := f.svc.SetMember(t.Context(), 1, id, fabric.MemberInput{Source: fabric.SourceManual, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.SetMember(t.Context(), 1, id, fabric.MemberInput{Source: fabric.SourceAuto, Version: a.Version}); err != nil {
		t.Fatal(err)
	}
	got := runBatch(t, f, change)
	if got.Status != fabric.ChangeFailed || got.Targets[0].Attempted || got.Targets[1].Attempted {
		t.Fatal("reused the old source assignment after it returned to the same fabric")
	}
}

func TestCollection_RejectsUnexpectedHostname(t *testing.T) {
	t.Parallel()
	f := setup(t, false)
	leaf := f.leaf["SZX9-LEF01"]
	f.net.configs[leaf.IP] = fabric.LeafConfig("other", gateway, true)
	got := f.collect(t, "a6b9e884-c1b7-4d79-a8ff-1e8b190b975a")
	if got.Targets[0].ErrorCode != "identity_mismatch" || got.FailedCount != 1 {
		t.Fatalf("unexpected target: %+v", got)
	}
	checkCoverage(t, f, f.fabric.ID, leaf.ID, "failed")
}

func TestCollection_RecoveryPublishesEachFailureOnce(t *testing.T) {
	t.Parallel()
	f := setup(t, false)
	ctx := t.Context()
	first := f.collect(t, "ac1b9cd2-6fdb-44a5-b497-54b162791494")
	c, err := f.svc.RequestCollection(ctx, 1, f.fabric.ID, fabric.CollectionInput{RequestKey: "1085430b-392d-40b4-bc52-93167d61b8be", Mode: fabric.ModeConfiguration})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&fabric.Collection{}).Where("id = ?", c.ID).Updates(map[string]any{
		"status": fabric.CollectionRunning, "started_at": time.Now().Add(-24 * time.Hour),
	}).Error; err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := f.runner.RunRecover(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.runner.RunCollection(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	checkCoverage(t, f, f.fabric.ID, first.Targets[0].DeviceID, "partial")
	var count int64
	err = f.db.Table("fabric_observation_attempts").Where("collection_id = ? AND status = 'failed'", c.ID).Count(&count).Error
	if err != nil || count != 3 {
		t.Fatalf("recorded %d failed attempts, %v", count, err)
	}
}

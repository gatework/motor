package firemon_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gatework/motor/internal/netops/firemon"
)

func TestCollectionScheduleOwnershipAndConcurrency(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	if err := f.db.Exec("INSERT INTO users(id,username,password_hash) VALUES(87,'schedule_owner','unused')").Error; err != nil {
		t.Fatal(err)
	}
	inst, err := f.svc.CreateInstance(ctx, 87, firemon.InstanceInput{DeviceID: f.dev.ID})
	if err != nil {
		t.Fatal(err)
	}
	peer := f.standby(t, *inst.ClusterID, "schedule-peer", "10.9.0.2")
	in := firemon.ScheduleInput{Enabled: true, Frequency: "daily", TimeOfDay: "02:00", IntervalHours: 6}
	plan, err := f.svc.SetCollectionSchedule(ctx, 87, peer.ID, in)
	if err != nil || plan.InstanceID != inst.ID || plan.Version != 1 || plan.NextRunAt == nil {
		t.Fatalf("create=%+v %v", plan, err)
	}
	if _, err := f.svc.SetCollectionSchedule(ctx, 87, inst.ID, in); !errors.Is(err, firemon.ErrConflict) {
		t.Fatalf("stale=%v", err)
	}
	in.Version = 1
	in.Frequency = "hourly"
	plan, err = f.svc.SetCollectionSchedule(ctx, 87, inst.ID, in)
	if err != nil || plan.Version != 2 || !plan.Enabled {
		t.Fatalf("update=%+v %v", plan, err)
	}
	setDue := func() {
		t.Helper()
		if err := f.db.Model(&plan).Update("next_run_at", f.db.NowFunc().Add(-time.Hour)).Error; err != nil {
			t.Fatal(err)
		}
	}
	setDue()
	formerStandalone := plan
	formerStandalone.InstanceID = peer.ID
	past := f.db.NowFunc().Add(-time.Hour)
	formerStandalone.NextRunAt = &past
	if err := f.db.Create(&formerStandalone).Error; err != nil {
		t.Fatal(err)
	}
	f.run.SetScheduleAuthorizer(func(context.Context, int64, string) (bool, error) { return true, nil })
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			if err := f.run.Process(ctx, "firemon:collection-schedule", 0); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if err := f.db.Take(&formerStandalone, peer.ID).Error; err != nil || formerStandalone.Enabled {
		t.Fatalf("second schedule after HA merge = %+v, %v", formerStandalone, err)
	}
	jobs, err := f.svc.Collections(ctx, 87, firemon.CollectionFilter{})
	if err != nil || jobs.Count != 1 || jobs.List[0].TargetCount != 2 {
		t.Fatalf("collections=%+v %v", jobs, err)
	}
	if _, err := f.svc.CreateCollection(ctx, 87, firemon.CollectionInput{Kind: firemon.CollectCapture, InstanceIDs: []int64{inst.ID}, RequestKey: key2}); !errors.Is(err, firemon.ErrConflict) {
		t.Fatalf("busy=%v", err)
	}
	f.work(t)
	run, err := f.svc.Collection(ctx, jobs.List[0].ID)
	if err != nil || run.Status != firemon.CollectionSucceeded {
		t.Fatalf("scheduled capture = %+v, %v", run, err)
	}
	var digest string
	for _, target := range run.Targets {
		if target.SnapshotID == nil {
			t.Fatal("successful member has no captured snapshot")
		}
		snap, err := f.svc.Snapshot(ctx, *target.SnapshotID)
		if err != nil || snap.Origin != firemon.OriginCapture || !snap.Complete || snap.SourceDigest == "" || (digest != "" && digest != snap.SourceDigest) {
			t.Fatalf("scheduled member evidence = %+v, %v", snap, err)
		}
		digest = snap.SourceDigest
	}
	setDue()
	f.run.SetScheduleAuthorizer(func(_ context.Context, _ int64, key string) (bool, error) { return key != firemon.PermConfig, nil })
	if err := f.run.Process(ctx, "firemon:collection-schedule", 0); err != nil {
		t.Fatal(err)
	}
	plan = firemon.CollectionSchedule{}
	if err := f.db.Take(&plan, inst.ID).Error; err != nil || plan.Enabled || plan.NextRunAt != nil || plan.Version != 3 {
		t.Fatalf("revoked=%+v %v", plan, err)
	}
}

func TestCaptureAndImportExcludeEachOther(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	inst, err := f.svc.CreateInstance(ctx, 1, firemon.InstanceInput{DeviceID: f.dev.ID})
	if err != nil {
		t.Fatal(err)
	}
	in := firemon.CollectionInput{Kind: firemon.CollectCapture, InstanceIDs: []int64{inst.ID}, RequestKey: key1}
	job, err := f.svc.CreateCollection(ctx, 1, in)
	if err != nil {
		t.Fatal(err)
	}
	upload := firemon.ImportInput{RequestKey: key1, Text: f.config, Complete: true}
	if _, err := f.svc.CreateImport(ctx, 1, inst.ID, upload); !errors.Is(err, firemon.ErrConflict) {
		t.Fatalf("import during capture = %v", err)
	}
	if err := f.svc.CancelCollection(ctx, job.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.CreateImport(ctx, 1, inst.ID, upload); err != nil {
		t.Fatal(err)
	}
	in.RequestKey = key2
	if _, err := f.svc.CreateCollection(ctx, 1, in); !errors.Is(err, firemon.ErrConflict) {
		t.Fatalf("capture during import = %v", err)
	}
}

func TestImportRequiresReviewedSnapshotWhenSpecified(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	inst, err := f.svc.CreateInstance(ctx, 1, firemon.InstanceInput{DeviceID: f.dev.ID})
	if err != nil {
		t.Fatal(err)
	}
	base := int64(0)
	one, err := f.svc.CreateImport(ctx, 1, inst.ID, firemon.ImportInput{RequestKey: key1, Text: f.config, Complete: true, ExpectedSnapshotID: &base})
	if err != nil {
		t.Fatal(err)
	}
	two, err := f.svc.CreateImport(ctx, 1, inst.ID, firemon.ImportInput{RequestKey: key2, Text: f.config + "\n", Complete: true, ExpectedSnapshotID: &base})
	if err != nil {
		t.Fatal(err)
	}
	f.work(t)
	first, err := f.svc.Import(ctx, one.ID)
	if err != nil || first.SnapshotID == nil {
		t.Fatalf("first=%+v %v", first, err)
	}
	second, err := f.svc.Import(ctx, two.ID)
	if err != nil || second.Status != firemon.JobFailed || second.SnapshotID != nil {
		t.Fatalf("stale=%+v %v", second, err)
	}
	if _, err := f.svc.CreateImport(ctx, 1, inst.ID, firemon.ImportInput{RequestKey: key3, Text: f.config, Complete: true, ExpectedSnapshotID: &base}); !errors.Is(err, firemon.ErrConflict) {
		t.Fatalf("stale submit=%v", err)
	}
}

func TestRetryCollectionTargetsOnlyOneFirewall(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	other := f.dev
	other.ID, other.IP, other.Name = 0, "10.9.0.2", "DC-FW02"
	if err := f.db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for _, d := range []int64{f.dev.ID, other.ID} {
		inst, err := f.svc.CreateInstance(ctx, 1, firemon.InstanceInput{DeviceID: d})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, inst.ID)
	}
	input := firemon.CollectionInput{Kind: firemon.CollectCapture, InstanceIDs: ids, RequestKey: key1, BatchKey: key5}
	batch, err := f.svc.CreateCollection(ctx, 1, input)
	if err != nil {
		t.Fatal(err)
	}
	again, err := f.svc.CreateCollection(ctx, 1, input)
	if err != nil || again.ID != batch.ID {
		t.Fatalf("repeated capture = %+v %v", again, err)
	}
	f.dialErr = errors.New("lab target unavailable")
	f.work(t)
	retry, err := f.svc.RetryCollection(ctx, 1, batch.ID, ids[1], key2)
	if err != nil {
		t.Fatal(err)
	}
	out, err := f.svc.Collection(ctx, retry.ID)
	if err != nil || out.Attempt != 2 || out.RetryOf == nil || *out.RetryOf != batch.ID || out.BatchKey != key5 || len(out.Targets) != 1 || out.Targets[0].InstanceID != ids[1] {
		t.Fatalf("selected retry = %+v, %v", out, err)
	}
}

func TestRepublishArchivedBytesPreservesObservation(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	inst, err := f.svc.CreateInstance(ctx, 1, firemon.InstanceInput{DeviceID: f.dev.ID})
	if err != nil {
		t.Fatal(err)
	}
	in := firemon.ImportInput{RequestKey: key1, Text: f.config, Complete: true}
	if _, err = f.svc.CreateImport(ctx, 1, inst.ID, in); err != nil {
		t.Fatal(err)
	}
	f.work(t)
	var before firemon.Instance
	if err = f.db.Take(&before, inst.ID).Error; err != nil || before.BasisObservedAt == nil || before.CurrentSnapshotID == nil {
		t.Fatalf("missing original basis: %v", err)
	}
	if err = f.db.Model(&firemon.Snapshot{}).Where("id = ?", *before.CurrentSnapshotID).Updates(map[string]any{"parser_version": "previous-model", "revision": strings.Repeat("1", 64)}).Error; err != nil {
		t.Fatal(err)
	}
	in.RequestKey, in.ExpectedSnapshotID = key2, before.CurrentSnapshotID
	if _, err = f.svc.CreateImport(ctx, 1, inst.ID, in); err != nil {
		t.Fatal(err)
	}
	f.work(t)
	var after firemon.Instance
	if err = f.db.Take(&after, inst.ID).Error; err != nil {
		t.Fatal(err)
	}
	if after.CurrentSnapshotID == nil || *after.CurrentSnapshotID == *before.CurrentSnapshotID || after.BasisObservedAt == nil || !after.BasisObservedAt.Equal(*before.BasisObservedAt) {
		t.Fatalf("republished basis=%v time=%v", after.CurrentSnapshotID, after.BasisObservedAt)
	}
	snap, err := f.svc.Snapshot(ctx, *after.CurrentSnapshotID)
	if err != nil || snap.CapturedAt != nil {
		t.Fatalf("unexpected measured capture time: %v, %v", snap.CapturedAt, err)
	}
}

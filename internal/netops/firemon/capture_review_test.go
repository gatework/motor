package firemon_test

import (
	"testing"
	"time"

	"github.com/gatework/motor/internal/netops/firemon"
)

func TestCapturedResultNeedsLaterMatchingObservation(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	inst, err := f.svc.CreateInstance(ctx, 1, firemon.InstanceInput{DeviceID: f.dev.ID})
	if err != nil {
		t.Fatal(err)
	}
	since := time.Now().Add(-time.Minute)
	capture, err := f.svc.CreateCollection(ctx, 1, firemon.CollectionInput{RequestKey: key1, Kind: firemon.CollectCapture, InstanceIDs: []int64{inst.ID}})
	if err != nil {
		t.Fatal(err)
	}
	f.work(t)
	detail, err := f.svc.Collection(ctx, capture.ID)
	if err != nil || len(detail.Targets) != 1 || detail.Targets[0].SnapshotID == nil {
		t.Fatalf("capture: %v", err)
	}
	snap, err := f.svc.Snapshot(ctx, *detail.Targets[0].SnapshotID)
	if err != nil {
		t.Fatal(err)
	}
	plan := firemon.ReviewedChange{InstanceID: inst.ID, DeviceID: f.dev.ID, PolicyContextID: inst.PolicyContextID, Vendor: inst.Vendor, Context: inst.Context, Expected: snap.SemanticDigest}
	check := func(p firemon.ReviewedChange, s time.Time) error {
		_, err := firemon.VerifyCapturedResult(f.db, p, s)
		return err
	}
	if err := check(plan, since); err != nil {
		t.Fatalf("matching collection: %v", err)
	}
	if check(plan, time.Now()) == nil {
		t.Fatal("pre-execution evidence accepted")
	}
	wrong := plan
	wrong.Expected = "different"
	if check(wrong, since) == nil {
		t.Fatal("other configuration accepted")
	}
	wrong = plan
	wrong.DeviceID++
	if check(wrong, since) == nil {
		t.Fatal("other device accepted")
	}
	if err := f.db.Model(&firemon.Instance{}).Where("id=?", inst.ID).Update("last_origin", "import").Error; err != nil {
		t.Fatal(err)
	}
	if check(plan, since) == nil {
		t.Fatal("manually imported current state accepted")
	}
}

func TestSubmissionRequiresActualRowAndAcceptedModifications(t *testing.T) {
	r := firemon.ReviewedChange{ModifiedRules: 1, Rows: []firemon.Row{{Key: "row-1"}}}
	if err := r.BindSubmission(key1, "row-2", true); err == nil {
		t.Fatal("different row bound")
	}
	if err := r.BindSubmission(key1, "row-1", false); err == nil {
		t.Fatal("rule modification accepted without consent")
	}
	if err := r.BindSubmission(key1, "row-1", true); err != nil || r.BatchID != key1 || r.RowKey != "row-1" {
		t.Fatalf("bound submission: %v", err)
	}
	r.Rows = append(r.Rows, firemon.Row{Key: "row-2"})
	if err := r.BindSubmission(key1, "row-1", true); err == nil {
		t.Fatal("multiple rows hidden as one row")
	}
}

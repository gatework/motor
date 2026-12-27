package fabric

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/database/dbtest"
)

func TestObservationPublicationOrder(t *testing.T) {
	t.Parallel()
	db := dbtest.New(t)
	now := time.Now().Truncate(time.Microsecond)
	d := device.Device{IP: "192.0.2.10", Name: "leaf", Role: "leaf_switch", Type: "switch", Status: device.StatusActive,
		GroupSource: device.SourceAuto, ClassificationSource: device.SourceManual, Version: 1}
	f := Fabric{Code: "lab", Name: "lab", RuntimeMinutes: 5, ConfigMinutes: 30}
	for _, row := range []any{&d, &f} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	batches := make([]Collection, 3)
	for i := range batches {
		batches[i] = Collection{FabricID: f.ID, Mode: ModeConfiguration, Trigger: TriggerManual, Status: CollectionSucceeded}
	}
	if err := db.Create(&batches).Error; err != nil {
		t.Fatal(err)
	}
	write := func(i int, at time.Time, status string) {
		t.Helper()
		row := Observation{DeviceID: d.ID, Dimension: "configuration", FabricID: f.ID, IdentityGeneration: 1, MemberGeneration: 1,
			CollectionID: &batches[i].ID, AttemptCollectionID: &batches[i].ID, ObservedAt: at, AttemptedAt: at,
			Status: status, AttemptStatus: status, Data: json.RawMessage(`{"format":1}`)}
		if err := publishObservation(db, row); err != nil {
			t.Fatal(err)
		}
	}
	write(1, now, "complete")
	write(0, now.Add(time.Minute), "failed")  // earlier batch, late delivery
	write(2, now.Add(-time.Minute), "failed") // clock regressed
	var cached Observation
	if err := db.Take(&cached, "device_id = ?", d.ID).Error; err != nil {
		t.Fatal(err)
	}
	if cached.AttemptCollectionID == nil || *cached.AttemptCollectionID != batches[1].ID || cached.AttemptStatus != "complete" {
		t.Fatalf("late observation changed the current batch: %+v", cached)
	}
	if effectiveStatus(cached, f, now.Add(-time.Second)) != evidence.StatusPartial {
		t.Fatal("future evidence was treated as current")
	}
}

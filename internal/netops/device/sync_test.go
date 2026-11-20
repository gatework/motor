package device_test

import (
	"context"
	"testing"

	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/database/dbtest"
)

type fakeSource struct{ facts []device.Facts }

func (f fakeSource) Configured() bool { return true }

func (f fakeSource) Fetch(context.Context) ([]device.Facts, error) { return f.facts, nil }

func TestSyncer_KeepsManualFields(t *testing.T) {
	t.Parallel()
	db := dbtest.New(t)
	ctx := t.Context()
	groups := device.NewGroups(db)
	szx9, err := groups.Create(ctx, 1, device.GroupInput{Code: "szx9", Name: "SZX9", Marker: "szx9", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	src := fakeSource{facts: []device.Facts{
		{IP: "10.1.0.1", Name: "SZX9-CSW01", Vendor: "huawei"},
		{IP: "10.1.0.2", Name: "SHA-FW01", Vendor: "hillstone"},
	}}
	s := device.NewSyncer(db, nil, src, nil)
	run := func() {
		t.Helper()
		if err := db.Model(&device.SyncState{}).Where("id = 1").Update("status", device.SyncQueued).Error; err != nil {
			t.Fatal(err)
		}
		if err := s.RunSync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	run()

	svc := device.NewService(db)
	list, err := svc.List(ctx, device.Filter{})
	if err != nil || list.Count != 2 {
		t.Fatalf("List() = %d, %v", list.Count, err)
	}
	csw := list.List[0]
	if csw.Role != "core_switch" || csw.GroupID == nil || *csw.GroupID != szx9.ID {
		t.Fatalf("classified device = %+v", csw)
	}

	// Pin the firewall's role by hand; the next sync must keep it.
	fw := list.List[1]
	if _, err := svc.Update(ctx, 1, fw.ID, device.Update{
		Version: fw.Version, GroupSource: device.SourceAuto, Role: "edge", Type: "firewall",
		ClassificationSource: device.SourceManual, Status: device.StatusActive,
	}); err != nil {
		t.Fatal(err)
	}
	run()
	got, err := svc.Get(ctx, fw.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Role != "edge" || got.Status != device.StatusActive {
		t.Fatalf("after resync = role %s status %s, want manual role kept", got.Role, got.Status)
	}
	st, err := s.Status(ctx)
	if err != nil || st.Status != device.SyncSucceeded || st.Updated != 2 || st.Imported != 0 {
		t.Fatalf("Status() = %+v, %v", st, err)
	}
}

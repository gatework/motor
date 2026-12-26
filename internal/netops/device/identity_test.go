package device_test

import (
	"errors"
	"testing"

	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/database/dbtest"
)

func TestIdentityConfirmation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := dbtest.New(t)
	src := fakeSource{facts: []device.Facts{{IP: "192.0.2.14", Name: "SITE-LEF01", Serial: "A", Vendor: "cisco"}}}
	syncer := device.NewSyncer(db, nil, src, nil)
	svc := device.NewService(db)
	run := func() device.Device {
		t.Helper()
		if err := db.WithContext(ctx).Model(&device.SyncState{}).Where("id = 1").Updates(map[string]any{"run_id": 1, "status": device.SyncQueued}).Error; err != nil {
			t.Fatal(err)
		}
		if err := syncer.RunSync(ctx); err != nil {
			t.Fatal(err)
		}
		rows, err := svc.List(ctx, device.Filter{})
		if err != nil || rows.Count != 1 {
			t.Fatalf("inventory = %+v, %v", rows, err)
		}
		return rows.List[0]
	}
	first := run()
	if first.IdentityGeneration != 1 || first.IdentityConflict {
		t.Fatalf("first = %+v", first)
	}
	pinned, err := svc.Update(ctx, 1, first.ID, device.Update{Version: first.Version, GroupSource: device.SourceManual, ClassificationSource: device.SourceManual,
		Status: device.StatusActive, Role: "border_switch", Type: "switch", Notes: "retain", Owner: "ops"})
	if err != nil || pinned.IdentityGeneration != first.IdentityGeneration {
		t.Fatalf("manual = %+v %v", pinned, err)
	}
	src.facts[0].Serial = ""
	steady := run()
	if steady.Serial != "A" || steady.IdentityGeneration != 1 || steady.IdentityConflict {
		t.Fatalf("missing serial = %+v", steady)
	}
	src.facts[0] = device.Facts{IP: first.IP, Name: "SITE-LEF02", Serial: "B"}
	conflict := run()
	if conflict.Serial != "A" || conflict.Name != first.Name || !conflict.IdentityConflict || conflict.IdentityGeneration != 1 || conflict.PendingSerial != "B" || !conflict.LastSyncedAt.Equal(*steady.LastSyncedAt) {
		t.Fatalf("conflict = %+v", conflict)
	}
	in := device.IdentityConfirmation{Version: conflict.Version, IdentityGeneration: 1, Serial: "B", Reason: "replaced chassis"}
	if _, err = svc.ConfirmIdentity(ctx, 1, first.ID, device.IdentityConfirmation{Version: conflict.Version, IdentityGeneration: 1, Serial: "B", Reason: "  "}); !errors.Is(err, apperr.ErrInvalid) {
		t.Fatalf("missing reason = %v", err)
	}
	src.facts[0].Serial = "C"
	next := run()
	if _, err = svc.ConfirmIdentity(ctx, 1, first.ID, in); !errors.Is(err, device.ErrConflict) {
		t.Fatalf("stale version = %v", err)
	}
	in.Version = next.Version
	if _, err = svc.ConfirmIdentity(ctx, 1, first.ID, in); !errors.Is(err, device.ErrConflict) {
		t.Fatalf("stale serial = %v", err)
	}
	in.Serial = "C"
	in.IdentityGeneration = 2
	if _, err = svc.ConfirmIdentity(ctx, 1, first.ID, in); !errors.Is(err, device.ErrConflict) {
		t.Fatalf("stale generation = %v", err)
	}
	in.IdentityGeneration = 1
	if err = db.WithContext(ctx).Exec("INSERT INTO device_leases(device_id,holder,expires_at) VALUES (?, 'test', now()+interval '1 minute')", first.ID).Error; err != nil {
		t.Fatal(err)
	}
	if _, err = svc.ConfirmIdentity(ctx, 1, first.ID, in); !errors.Is(err, device.ErrConflict) {
		t.Fatalf("leased = %v", err)
	}
	if err = db.WithContext(ctx).Exec("DELETE FROM device_leases WHERE device_id = ?", first.ID).Error; err != nil {
		t.Fatal(err)
	}
	replaced, err := svc.ConfirmIdentity(ctx, 1, first.ID, in)
	if err != nil || replaced.IdentityConflict || replaced.IdentityGeneration != 2 || replaced.Status != device.StatusPending || replaced.PendingSerial != "" || replaced.Serial != "C" || replaced.LastSyncedAt != nil || replaced.Notes != "retain" || replaced.Owner != "ops" || replaced.Role != "border_switch" || replaced.Vendor != "" {
		t.Fatalf("confirmed = %+v, %v", replaced, err)
	}
	if _, err = svc.ConfirmIdentity(ctx, 1, first.ID, in); !errors.Is(err, device.ErrConflict) {
		t.Fatalf("repeated confirmation = %v", err)
	}
	var confirmations int64
	if err = db.WithContext(ctx).Table("device_identity_confirmations").Where("device_id = ? AND generation = 1 AND previous_serial = 'A' AND accepted_serial = 'C' AND confirmed_by = 1 AND reason = ?", first.ID, in.Reason).Count(&confirmations).Error; err != nil || confirmations != 1 {
		t.Fatalf("confirmations = %d, %v", confirmations, err)
	}
	d := run()
	if d.Name != "SITE-LEF02" || d.Serial != "C" || d.IdentityGeneration != 2 || d.IdentityConflict || d.Status != device.StatusPending || d.Role != "border_switch" {
		t.Fatalf("rediscovered = %+v", d)
	}
}

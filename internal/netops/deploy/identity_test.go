package deploy_test

import (
	"context"
	"log/slog"
	"testing"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/deploy"
	"github.com/gatework/motor/internal/netops/device"
)

func TestIdentityGuardAtIntent(t *testing.T) {
	t.Parallel()
	for _, field := range []string{"serial", "transport", "conflict", "generation", "legacy"} {
		t.Run(field, func(t *testing.T) {
			t.Parallel()
			f := setup(t)
			target := f.queue(t, "aa981f51-d850-43a8-9aaa-21cf21d15304")
			if field == "legacy" {
				if err := f.db.Model(&deploy.Target{}).Where("id = ?", target.ID).Update("identity_snapshot", nil).Error; err != nil {
					t.Fatal(err)
				}
			}
			var sent, closed bool
			dial := func(context.Context, access.Target) (deploy.Session, error) {
				d := f.db.Model(&device.Device{}).Where("id = ?", f.dev.ID)
				var err error
				switch field {
				case "serial":
					err = d.Update("serial", "another-device").Error
				case "generation":
					err = d.Update("identity_generation", 2).Error
				case "conflict":
					err = d.Update("identity_conflict", true).Error
				case "transport":
					err = f.db.Create(&access.ConnectionSetting{DeviceID: f.dev.ID, Protocol: "telnet", Version: 1}).Error
				default:
					t.Fatal("opened session for unbound legacy deployment")
				}
				if err != nil {
					t.Fatal(err)
				}
				return session{executed: &sent, closed: &closed}, nil
			}
			r := deploy.NewRunner(f.svc, f.leases, dial, slog.New(slog.DiscardHandler), nil)
			if err := r.RunTarget(t.Context(), target.ID); err != nil {
				t.Fatal(err)
			}
			if err := f.db.Take(&target, target.ID).Error; err != nil {
				t.Fatal(err)
			}
			if sent || closed != (field != "legacy") || target.Attempted || target.Status != deploy.TargetFailed {
				t.Fatalf("sent=%v closed=%v target=%s", sent, closed, target.Status)
			}
		})
	}
}

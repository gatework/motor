package fabric_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/netops/fabric"
)

func TestChange_StopsWhenVerifiedOutcomeCannotBeRecorded(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name         string
		failure      string
		holdTerminal bool
	}{
		{"zero affected on success", "RETURN NULL;", false},
		{"terminal writes unavailable until recovery", "RAISE EXCEPTION 'terminal storage unavailable';", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := setupOwned(t, true)
			ctx := t.Context()
			first, next := f.leaf["SZX9-LEF02"], f.leaf["SZX9-LEF03"]
			f.net.configs[next.IP] = fabric.LeafConfig("SZX9-LEF03", "", true)
			f.collect(t, "ad1f0f8e-0b6f-4b1e-9d55-2f2b0f1c9a01")
			ch, err := f.svc.CreateChange(ctx, 1, f.fabric.ID, fabric.ChangeInput{
				ChangeSpec: f.gatewaySpec(first.Name, next.Name), RequestKey: "ad1f0f8e-0b6f-4b1e-9d55-2f2b0f1c9a02",
			})
			if err != nil {
				t.Fatal(err)
			}
			reviewed, err := f.svc.ApproveChange(ctx, 2, ch.ID, fabric.Review{Version: ch.Version, WindowStart: time.Now().Add(-time.Hour), WindowEnd: time.Now().Add(time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			if err := f.svc.ExecuteChange(ctx, 1, ch.ID, reviewed.Version); err != nil {
				t.Fatal(err)
			}
			// Inject a storage failure after write intent, receipts and readback.
			if err := f.db.Exec(`CREATE FUNCTION skip_verified() RETURNS TRIGGER LANGUAGE plpgsql AS
		$$ BEGIN ` + tc.failure + ` END $$`).Error; err != nil {
				t.Fatal(err)
			}
			predicate := "NEW.status = 'succeeded'"
			if tc.holdTerminal {
				predicate = "NEW.status IN ('succeeded', 'uncertain')"
			}
			if err := f.db.Exec(`CREATE TRIGGER skip_verified BEFORE UPDATE ON fabric_change_targets
		FOR EACH ROW WHEN (` + predicate + `) EXECUTE FUNCTION skip_verified()`).Error; err != nil {
				t.Fatal(err)
			}
			writes := map[string]int{}
			for _, leaf := range []device.Device{first, next} {
				f.net.writes[leaf.IP] = func(config string) string {
					writes[leaf.IP]++
					return strings.Replace(config, "  vrf member tenant\n", "  vrf member tenant\n  ip address "+gateway+"\n", 1)
				}
			}
			if err := f.runner.RunChange(ctx, ch.ID); err == nil {
				t.Fatal("missing terminal row was accepted")
			}
			if tc.holdTerminal {
				if err := f.db.Exec("DROP TRIGGER skip_verified ON fabric_change_targets").Error; err != nil {
					t.Fatal(err)
				}
				stale := time.Now().Add(-time.Hour)
				if err := f.db.Model(&fabric.ChangeTarget{}).Where("id = ?", ch.Targets[0].ID).Update("started_at", stale).Error; err != nil {
					t.Fatal(err)
				}
			}
			if err := f.runner.RunRecover(ctx); err != nil {
				t.Fatal(err)
			}
			if err := f.runner.RunChange(ctx, ch.ID); err != nil {
				t.Fatal(err)
			}
			got, err := f.svc.Change(ctx, ch.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.Status != fabric.ChangeUncertain || got.Targets[0].Status != fabric.ChangeTargetUncertain ||
				!got.Targets[0].Verified || got.Targets[0].RuntimeResult != "pass" || got.Targets[1].Status != fabric.ChangeTargetCancelled ||
				writes[first.IP] != 1 || writes[next.IP] != 0 {
				t.Fatalf("change = %+v, device writes = %v", got, writes)
			}
			if err := f.leases.Acquire(ctx, first.ID, "probe", time.Minute); !errors.Is(err, access.ErrQuarantined) {
				t.Fatalf("first device lease = %v, want quarantine", err)
			}
		})
	}
}

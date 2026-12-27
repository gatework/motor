package fabric

import (
	"errors"
	"testing"
	"time"

	"github.com/gatework/fabric/review"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/device"
)

func TestStoredPlanRequiresExactReview(t *testing.T) {
	t.Parallel()
	src, err := review.NewSource(testLeaf(parsed(t, LeafConfig("LEAF-A", "10.10.0.1/24", true))), 10010)
	if err != nil {
		t.Fatal(err)
	}
	d := device.Device{ID: 7, Name: "LEAF-B", IP: "10.0.0.7"}
	target, err := review.PlanIncrement(t.Context(), review.Increment{Kind: review.AddGateway, Source: src, SourceID: "1",
		Target: testLeaf(parsed(t, LeafConfig(d.Name, "", true))), Device: planDevice(d, platformNXOS), Created: time.Now()})
	if err != nil || target.Status != review.Ready {
		t.Fatalf("preview: %+v %v", target, err)
	}
	p, err := bindPlan(d, platformNXOS, int(target.VLAN), target.Plan)
	if err != nil {
		t.Fatal(err)
	}
	spec := ChangeSpec{SourceDeviceID: 1, Kind: kindSVIGateway, VNI: 10010, TargetDeviceIDs: []int64{7}}
	hash, err := specHash(5, spec)
	if err != nil {
		t.Fatal(err)
	}
	ch := Change{ID: 3, FabricID: 5, TargetCount: 1, PayloadHash: hash, Kind: spec.Kind, VNI: spec.VNI, SourceDeviceID: &spec.SourceDeviceID}
	tg := ChangeTarget{ChangeID: 3, DeviceID: d.ID, DeviceIP: d.IP, DeviceName: d.Name, Profile: p.profile, Position: 1, Status: ChangeTargetPending,
		AssuranceScope: TargetScope{FabricID: 5, VNI: 10010, Region: "west", VRF: "tenant", ExecutionOwner: "motor", Source: access.Identity{ID: 1}, Target: access.Identity{ID: d.ID}},
		VLAN:           p.vlan, Plan: string(p.plan), PlanSHA256: p.planSHA256, ExpectedFingerprint: p.fingerprint, Commands: p.commands, Rollback: p.rollback}
	if err := verifyStoredPlans(ch, []ChangeTarget{tg}); err != nil {
		t.Fatal(err)
	}
	for name, alter := range map[string]func(*Change, *ChangeTarget){
		"vrf":             func(_ *Change, tg *ChangeTarget) { tg.AssuranceScope.VRF = "other" },
		"region":          func(_ *Change, tg *ChangeTarget) { tg.AssuranceScope.Region = "other" },
		"execution owner": func(_ *Change, tg *ChangeTarget) { tg.AssuranceScope.ExecutionOwner = "cli" },
		"source":          func(ch *Change, _ *ChangeTarget) { ch.SourceDeviceID = new(int64(42)) },
		"kind":            func(ch *Change, _ *ChangeTarget) { ch.Kind = kindVLANVNI },
		"vni":             func(ch *Change, _ *ChangeTarget) { ch.VNI++ },
		"vlan":            func(_ *Change, tg *ChangeTarget) { tg.VLAN++ },
		"device":          func(_ *Change, tg *ChangeTarget) { tg.DeviceID++ },
		"address":         func(_ *Change, tg *ChangeTarget) { tg.DeviceIP = "10.0.0.9" },
		"name":            func(_ *Change, tg *ChangeTarget) { tg.DeviceName = "OTHER" },
		"profile":         func(_ *Change, tg *ChangeTarget) { tg.Profile = "other" },
		"attempted":       func(_ *Change, tg *ChangeTarget) { tg.Attempted = true },
		"legacy": func(_ *Change, tg *ChangeTarget) {
			tg.Plan = `{"format":1}`
			tg.PlanSHA256 = string(evidence.DigestString(tg.Plan))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c, row := ch, tg
			alter(&c, &row)
			if err := verifyStoredPlans(c, []ChangeTarget{row}); !errors.Is(err, errPlanUnavailable) {
				t.Fatalf("mismatched stored repair admitted: %v", err)
			}
		})
	}
}

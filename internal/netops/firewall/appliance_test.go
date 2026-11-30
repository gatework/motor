package firewall_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/netops/firewall"
)

// Firewalls of the inventory are discovered, suggested as HA pairs by name,
// onboarded into one cluster, and only the active member represents it.
func TestDiscoverAndOnboard(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	fw2 := f.firewallDevice(t, "DC-FW02", "10.9.0.2")
	sw := device.Device{IP: "10.9.0.9", Name: "DC-SW01", Vendor: "Huawei", Status: device.StatusActive,
		GroupSource: device.SourceAuto, ClassificationSource: device.SourceAuto, Version: 1}
	if err := f.db.Create(&sw).Error; err != nil {
		t.Fatal(err)
	}
	res, err := f.svc.Discover(ctx)
	if err != nil || res.Added != 2 {
		t.Fatalf("Discover() = %+v, %v", res, err)
	}
	if res, err = f.svc.Discover(ctx); err != nil || res.Added+res.Updated+res.Removed != 0 {
		t.Fatalf("repeated Discover() = %+v, %v", res, err)
	}
	a1, a2 := f.applianceOf(t, f.dev.ID), f.applianceOf(t, fw2.ID)
	if a1.Vendor != "paloalto" || a1.State != firewall.ApplianceDiscovered || a1.IP != "10.9.0.1" {
		t.Fatalf("appliance = %+v", a1)
	}
	sg := a1.Suggestion
	if sg == nil || sg.Name != "DC" || !slices.Equal(sg.ApplianceIDs, []int64{a1.ID, a2.ID}) || sg.ActiveApplianceID != 0 {
		t.Fatalf("suggestion = %+v", sg)
	}

	in := firewall.OnboardInput{Clusters: []firewall.OnboardCluster{{Name: sg.Name, ApplianceIDs: sg.ApplianceIDs}}}
	in.Clusters[0].ActiveApplianceID = a1.ID
	out, err := f.svc.Onboard(ctx, 1, in)
	if err != nil || len(out.Clusters) != 1 || len(out.InstanceIDs) != 2 {
		t.Fatalf("Onboard() = %+v, %v", out, err)
	}
	if _, err := f.svc.Onboard(ctx, 1, in); !errors.Is(err, firewall.ErrApplianceState) {
		t.Fatalf("repeated Onboard() = %v", err)
	}
	c, err := f.svc.Cluster(ctx, out.Clusters[0].ID)
	if err != nil || c.Mode != firewall.ModeActiveStandby || len(c.Members) != 2 || c.Members[0].Role != firewall.RoleActive || c.Consistent != nil {
		t.Fatalf("Cluster() = %+v, %v", c, err)
	}
	active, err := f.svc.Instances(ctx, firewall.InstanceFilter{Active: true})
	if err != nil || len(active.List) != 1 || *active.List[0].DeviceID != f.dev.ID || active.List[0].Role != firewall.RoleActive {
		t.Fatalf("Instances(active) = %+v, %v", active, err)
	}

	// Members with the same policy are consistent; a drifted standby is not.
	for i, id := range out.InstanceIDs {
		text := f.config
		if i == 1 {
			text += "set address drift ip-netmask 192.0.2.8/32\n"
		}
		if _, err := f.svc.CreateImport(ctx, 1, id, firewall.ImportInput{RequestKey: []string{key1, key2}[i], Text: text, Complete: true}); err != nil {
			t.Fatal(err)
		}
	}
	f.work(t)
	if c, err = f.svc.Cluster(ctx, c.ID); err != nil || c.Consistent == nil || *c.Consistent || len(c.Issues) != 1 {
		t.Fatalf("Cluster() after imports = %+v, %v", c, err)
	}
}

// Device reports alone never change the representative. Confirmation is
// versioned, audited and independent of role evidence.
func TestManualRepresentativeAndMembershipHistory(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	other := f.firewallDevice(t, "DC-FW02", "10.9.0.2")
	if _, err := f.svc.Discover(ctx); err != nil {
		t.Fatal(err)
	}
	a, b := f.applianceOf(t, f.dev.ID), f.applianceOf(t, other.ID)
	out, err := f.svc.Onboard(ctx, 3, firewall.OnboardInput{Clusters: []firewall.OnboardCluster{{Name: "DC", ApplianceIDs: []int64{a.ID, b.ID}}}})
	if err != nil {
		t.Fatal(err)
	}
	c := out.Clusters[0]
	if c.ActiveApplianceID != 0 || c.ConfirmedAt != nil {
		t.Fatal("unconfirmed HA selected a representative")
	}
	list, err := f.svc.Instances(ctx, firewall.InstanceFilter{Active: true})
	if err != nil || len(list.List) != 0 {
		t.Fatalf("unconfirmed HA: %+v, %v", list, err)
	}
	f.prompts[a.DeviceID], f.prompts[b.DeviceID] = "admin@fw01(passive)>", "admin@fw02(active)>"
	if _, err = f.svc.CreateCollection(ctx, 3, firewall.CollectionInput{Kind: firewall.CollectCapture, RequestKey: key1, InstanceIDs: out.InstanceIDs}); err != nil {
		t.Fatal(err)
	}
	f.work(t)
	v, err := f.svc.Cluster(ctx, c.ID)
	if err != nil || v.ActiveApplianceID != 0 || v.Consistent == nil || !*v.Consistent {
		t.Fatalf("role observations changed representation: %+v, %v", v, err)
	}
	v, err = f.svc.Switchover(ctx, 9, c.ID, firewall.SwitchoverInput{ActiveApplianceID: b.ID, Version: v.Version})
	if err != nil || v.ActiveApplianceID != b.ID || len(v.Confirmations) != 1 || v.Confirmations[0].ActorID != 9 {
		t.Fatalf("confirmation: %+v, %v", v, err)
	}
	if _, err = f.svc.Switchover(ctx, 2, c.ID, firewall.SwitchoverInput{ActiveApplianceID: a.ID, Version: c.Version}); !errors.Is(err, firewall.ErrConflict) {
		t.Fatalf("stale confirmation: %v", err)
	}
	f.prompts[a.DeviceID] = "admin@fw01(active)>"
	if _, err = f.svc.CreateCollection(ctx, 3, firewall.CollectionInput{Kind: firewall.CollectLoginTest, RequestKey: key2, InstanceIDs: out.InstanceIDs}); err != nil {
		t.Fatal(err)
	}
	f.work(t)
	v, err = f.svc.Cluster(ctx, c.ID)
	if err != nil || v.ActiveApplianceID != b.ID || len(v.Issues) == 0 {
		t.Fatalf("split brain: %+v, %v", v, err)
	}
	a, b = f.applianceOf(t, a.DeviceID), f.applianceOf(t, b.DeviceID)
	if err = f.svc.Offboard(ctx, b.ID, b.Version); !errors.Is(err, firewall.ErrActiveMember) {
		t.Fatalf("offboard representative: %v", err)
	}
	if err = f.svc.Offboard(ctx, a.ID, a.Version); err != nil {
		t.Fatal(err)
	}
	archived, err := f.svc.Instance(ctx, out.InstanceIDs[0])
	if err != nil || archived.ArchivedAt == nil || archived.CurrentSnapshotID == nil {
		t.Fatalf("archived evidence: %+v, %v", archived, err)
	}
	if _, err = f.svc.Snapshot(ctx, *archived.CurrentSnapshotID); err != nil {
		t.Fatal(err)
	}
	if _, err = f.svc.CreateImport(ctx, 3, archived.ID, firewall.ImportInput{RequestKey: key3, Text: f.config, Complete: true}); !errors.Is(err, firewall.ErrArchived) {
		t.Fatalf("archived import: %v", err)
	}
	if _, err = f.svc.CreateCollection(ctx, 3, firewall.CollectionInput{Kind: firewall.CollectCapture, RequestKey: key3, InstanceIDs: []int64{archived.ID}}); !errors.Is(err, firewall.ErrArchived) {
		t.Fatalf("archived capture: %v", err)
	}
	if _, err = f.svc.CreateInstance(ctx, 3, firewall.InstanceInput{DeviceID: a.DeviceID}); !errors.Is(err, firewall.ErrApplianceState) {
		t.Fatalf("implicit re-enrollment: %v", err)
	}
	a = f.applianceOf(t, a.DeviceID)
	if a.State != firewall.ApplianceRetired || len(a.Instances) != 1 {
		t.Fatalf("offboard state: %+v", a)
	}
	if _, err = f.svc.SetApplianceIgnored(ctx, a.ID, a.Version, false); err != nil {
		t.Fatal(err)
	}
	next, err := f.svc.Onboard(ctx, 3, firewall.OnboardInput{Clusters: []firewall.OnboardCluster{{Name: "new", ApplianceIDs: []int64{a.ID}}}})
	if err != nil || next.InstanceIDs[0] == archived.ID {
		t.Fatalf("new membership: %+v, %v", next, err)
	}
	a = f.applianceOf(t, a.DeviceID)
	if len(a.Instances) != 2 {
		t.Fatalf("missing membership history: %+v", a.Instances)
	}
}

// Named contexts may belong to different domains within one physical HA group.
// A missing member or an ambiguous capture must never establish policy agreement.
func TestPolicyContextDomainAndEvidence(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	main, err := f.svc.CreateInstance(ctx, 4, firewall.InstanceInput{DeviceID: f.dev.ID})
	if err != nil {
		t.Fatal(err)
	}
	peer := f.standby(t, *main.ClusterID, "FW02", "192.0.2.12")
	d, err := f.svc.CreateDomain(ctx, firewall.DomainInput{Name: "tenant"})
	if err != nil {
		t.Fatal(err)
	}
	named, err := f.svc.CreateInstance(ctx, 4, firewall.InstanceInput{DeviceID: f.dev.ID, Context: "blue", DomainID: d.ID})
	if err != nil {
		t.Fatal(err)
	}
	importText := func(id int64, key, text string) firewall.InstanceView {
		t.Helper()
		ctx := t.Context()
		if _, err := f.svc.CreateImport(ctx, 4, id, firewall.ImportInput{RequestKey: key, Text: text, Complete: true}); err != nil {
			t.Fatal(err)
		}
		f.work(t)
		v, err := f.svc.Instance(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	importText(main.ID, key1, f.config)
	importText(peer.ID, key2, f.config)
	v := importText(named.ID, key3, "set vsys blue address app ip-netmask 192.0.2.1/32\n")
	if v.CurrentSnapshotID == nil || !v.BasisUsable {
		t.Fatal("single VSYS evidence should be usable")
	}
	c, err := f.svc.Cluster(ctx, *main.ClusterID)
	if err != nil || c.Consistent != nil {
		t.Fatalf("missing peer context: %+v, %v", c, err)
	}
	v = importText(named.ID, key4, "set vsys blue address app ip-netmask 192.0.2.1/32\nset vsys red address app ip-netmask 192.0.2.2/32\n")
	if v.LatestSnapshot == nil || v.LatestSnapshot.Complete || v.CurrentSnapshotID == nil || *v.CurrentSnapshotID == v.LatestSnapshot.ID {
		t.Fatalf("ambiguous VSYS replaced complete evidence: %+v", v)
	}
	v = importText(named.ID, key5, "set vsys red address app ip-netmask 192.0.2.2/32\n")
	if v.LatestSnapshot == nil || v.LatestSnapshot.Complete {
		t.Fatal("other tenant's native configuration became usable")
	}
	second, err := f.svc.CreateInstance(ctx, 4, firewall.InstanceInput{DeviceID: *peer.DeviceID, Context: "blue"})
	if err != nil || second.PolicyContextID != named.PolicyContextID || second.DomainID != d.ID {
		t.Fatalf("logical peer: %+v, %v", second, err)
	}
	if _, err = f.svc.UpdateInstance(ctx, 4, second.ID, firewall.InstanceUpdate{Name: second.Name, DomainID: main.DomainID, Version: second.Version}); err != nil {
		t.Fatal(err)
	}
	v, err = f.svc.Instance(ctx, named.ID)
	if err != nil || v.DomainID != main.DomainID {
		t.Fatalf("domain move did not reach peer: %+v, %v", v, err)
	}
	if _, err = f.svc.SaveSettings(ctx, 4, named.ID, firewall.Settings{Version: v.Version, ProtectedNetworks: []string{"198.51.100.0/24"}}); err != nil {
		t.Fatal(err)
	}
	seen, err := f.svc.Coverage(ctx, second.ID)
	if err != nil || !slices.Equal(seen.ProtectedNetworks, []string{"198.51.100.0/24"}) {
		t.Fatalf("scope lost on peer: %+v, %v", seen, err)
	}
	if _, err = f.svc.UpdateInstance(ctx, 4, second.ID, firewall.InstanceUpdate{Name: second.Name, DomainID: d.ID, Version: second.Version}); !errors.Is(err, firewall.ErrConflict) {
		t.Fatalf("stale scope update: %v", err)
	}
	f.config = "set vsys blue address app ip-netmask 192.0.2.1/32\nset vsys red address app ip-netmask 192.0.2.2/32\n"
	if _, err = f.svc.CreateCollection(ctx, 4, firewall.CollectionInput{RequestKey: key1, Kind: firewall.CollectCapture, InstanceIDs: []int64{named.ID}}); err != nil {
		t.Fatal(err)
	}
	f.work(t)
	v, err = f.svc.Instance(ctx, named.ID)
	if err != nil || v.BasisUsable || v.BasisReason != "latest_capture_incomplete" || v.CurrentSnapshotID == nil || v.LatestSnapshot.Complete {
		t.Fatalf("incomplete live evidence: %+v, %v", v, err)
	}
	// A partial offline import cannot clear the more recent live uncertainty.
	v = importText(named.ID, "12345678-1234-4123-8123-123456789101", "set vsys red address app ip-netmask 203.0.113.1/32")
	if v.BasisUsable || v.BasisReason != "latest_capture_incomplete" {
		t.Fatalf("partial import cleared live uncertainty: %+v", v)
	}
	v = importText(main.ID, "12345678-1234-4123-8123-123456789102", "set vsys blue address app ip-netmask 192.0.2.1/32")
	if v.LatestSnapshot == nil || v.LatestSnapshot.Complete {
		t.Fatal("default instance accepted a named VSYS")
	}
}

// Reobserving identical content moves the observation time, even when the
// archival ID is reused. Delayed work must not replace that newer evidence.
func TestRepeatedSnapshotObservationTime(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	inst, err := f.svc.CreateInstance(ctx, 1, firewall.InstanceInput{DeviceID: f.dev.ID})
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now().Add(-time.Hour).Truncate(time.Second)
	var first int64
	for i, item := range []struct {
		key, text string
		delta     time.Duration
	}{{key1, f.config, 0}, {key2, f.config, 2 * time.Minute}, {key3, f.config + "set address older ip-netmask 192.0.2.8/32\n", time.Minute}} {
		at := base.Add(item.delta)
		if _, err = f.svc.CreateImport(ctx, 1, inst.ID, firewall.ImportInput{RequestKey: item.key, Text: item.text, Complete: true, CapturedAt: &at}); err != nil {
			t.Fatal(err)
		}
		f.work(t)
		v, err := f.svc.Instance(ctx, inst.ID)
		if err != nil || v.CurrentSnapshotID == nil {
			t.Fatalf("step %d: %+v, %v", i, v, err)
		}
		if i == 0 {
			first = *v.CurrentSnapshotID
		}
		if *v.CurrentSnapshotID != first || (i > 0 && (v.SnapshotAt == nil || !v.SnapshotAt.Equal(base.Add(2*time.Minute)))) {
			t.Fatalf("delayed import replaced more recent evidence: %+v", v)
		}
	}
}

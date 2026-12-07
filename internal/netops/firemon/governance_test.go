package firemon_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gatework/firemon/traffic"
	"github.com/gatework/motor/internal/netops/firemon"
)

func governanceSnapshot(t *testing.T, f *fixture, name string) int64 {
	t.Helper()
	ctx := t.Context()
	inst, err := f.svc.CreateInstance(ctx, 1, firemon.InstanceInput{Name: name, Vendor: "paloalto"})
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(f.config, "protocol tcp port 443", "protocol tcp port 20-24")
	text = strings.ReplaceAll(text, "192.0.2.10/32", "192.0.2.0/24")
	imp, err := f.svc.CreateImport(ctx, 1, inst.ID, firemon.ImportInput{RequestKey: key1, Text: text, Complete: true})
	if err != nil {
		t.Fatal(err)
	}
	f.work(t)
	imp, err = f.svc.Import(ctx, imp.ID)
	if err != nil || imp.SnapshotID == nil {
		t.Fatalf("import: %+v, %v", imp, err)
	}
	return *imp.SnapshotID
}

func governanceReview(t *testing.T, f *fixture, snapshot int64, key string) firemon.GovernanceView {
	t.Helper()
	v, err := f.svc.Governance(t.Context(), snapshot, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	job, err := f.svc.CreateLifecycleJob(t.Context(), 1, snapshot, firemon.LifecycleInput{Kind: "risk", SettingsVersion: v.Settings.Version, RequestKey: key})
	if err != nil {
		t.Fatal(err)
	}
	f.work(t)
	v, err = f.svc.Governance(t.Context(), snapshot, time.Time{})
	if err != nil || v.Review == nil || v.Review.ID != job.ID || v.Review.Status != firemon.JobSucceeded {
		t.Fatalf("risk review: %+v, %v", v, err)
	}
	return v
}

func TestGovernanceFrozenExceptions(t *testing.T) {
	t.Parallel()
	f := setup(t)
	snap := governanceSnapshot(t, f, "risk")
	v := governanceReview(t, f, snap, key2)
	if len(v.Findings) != 1 || v.Findings[0].Status != "open" || v.Findings[0].Raw == nil {
		t.Fatalf("findings: %+v", v.Findings)
	}
	finding := v.Findings[0]
	if finding.ObjectID <= 0 {
		t.Fatal("finding has no catalogue object for its native rule")
	}
	scope := *finding.Raw
	if scope.Service.String() != "tcp/22" {
		t.Fatalf("port intersection = %s", scope.Service.String())
	}
	scope.Src, _ = traffic.ParseAddressSet("192.0.2.10")
	in := firemon.RiskExceptionInput{RequestKey: key3, ReviewID: v.Review.ID, ControlID: finding.ControlID, RuleID: finding.RuleID, Fingerprint: finding.Fingerprint, Title: "Maintenance", Owner: "netops", Reason: "approved maintenance", Scope: scope, StartsAt: time.Now().Add(-time.Hour).UTC().Truncate(time.Second), EndsAt: time.Now().Add(time.Hour).UTC().Truncate(time.Second)}
	record, err := f.svc.ApproveRiskException(t.Context(), 2, snap, in)
	if err != nil {
		t.Fatal(err)
	}
	again, err := f.svc.ApproveRiskException(t.Context(), 2, snap, in)
	if err != nil || again.ID != record.ID {
		t.Fatalf("repeat approval = %+v, %v", again, err)
	}
	in.RequestKey = key4
	in.Scope.Service = traffic.ProtocolService(traffic.ProtocolUDP)
	if _, err := f.svc.ApproveRiskException(t.Context(), 2, snap, in); err == nil {
		t.Fatal("exception expanded into another protocol")
	}
	checkState := func(ctx context.Context, at time.Time, state, status string) {
		t.Helper()
		view, err := f.svc.Governance(ctx, snap, at)
		if err != nil || len(view.Findings) != 1 || view.Findings[0].Status != status || len(view.Exceptions) != 1 || view.Exceptions[0].State != state {
			t.Fatalf("governance at %v = %+v, %v", at, view, err)
		}
		if status == "partial" && traffic.NewRegion(view.Findings[0].Remaining...).Overlaps(scope) {
			t.Fatal("approved scope remains in residual")
		}
	}
	checkState(t.Context(), time.Time{}, "active", "partial")
	checkState(t.Context(), in.EndsAt, "expired", "open")
	stale := v.Settings.Version
	v.Settings.Ports[0].Ports = "23"
	saved, err := f.svc.SaveRiskSettings(t.Context(), 2, snap, v.Settings)
	if err != nil || saved.Version == stale {
		t.Fatalf("save: %+v, %v", saved, err)
	}
	if _, err := f.svc.SaveRiskSettings(t.Context(), 2, snap, v.Settings); !errors.Is(err, firemon.ErrConflict) {
		t.Fatalf("stale revision: %v", err)
	}
	newReview := governanceReview(t, f, snap, key5)
	if !newReview.Findings[0].Raw.Service.ContainsSet(traffic.PortService(traffic.ProtocolTCP, traffic.PortRange{Low: 23, High: 23})) {
		t.Fatal("new port missing")
	}
	checkState(t.Context(), time.Time{}, "review", "open")
	if err := f.svc.RevokeRiskException(t.Context(), 2, record.ID); err != nil {
		t.Fatal(err)
	}
	checkState(t.Context(), time.Time{}, "revoked", "open")
}

// The instance revision, snapshot and management-domain route revision form one save boundary.
func TestGovernanceZoneSettingsTransaction(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	snapshot := governanceSnapshot(t, f, "zone settings")
	snap, err := f.svc.Snapshot(ctx, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	view, err := f.svc.Coverage(ctx, snap.InstanceID)
	if err != nil || len(view.Zones) < 2 || view.Origin != "all" {
		t.Fatalf("initial coverage: %+v %v", view, err)
	}
	domains, err := f.svc.Domains(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var in firemon.Settings
	// Decode the real HTTP body to exercise the optional cross-domain update.
	if err := json.Unmarshal([]byte(fmt.Sprintf(`{"version":%d,"snapshotId":%d,"domainRoutes":{"version":%d,"prefixes":["0.0.0.0/0"]},"explicitProtection":true,"protectedZones":[],"zoneBindings":{"inside":["192.0.2.0/24"]},"zoneExclusions":{"inside":["192.0.2.0/25"]},"zoneNotes":{"inside":"Reviewed"}}`, view.Version, snapshot, domains[0].Version)), &in); err != nil {
		t.Fatal(err)
	}
	result, err := f.svc.SaveSettings(ctx, 1, snap.InstanceID, in)
	if err != nil || result.Origin != "zones" || len(result.Networks) != 0 || !result.ExplicitProtection || result.ZoneNotes["inside"] != "Reviewed" {
		t.Fatalf("saved: %+v %v", result, err)
	}
	for _, z := range result.Zones {
		if z.ID == "inside" && (len(z.Networks) != 1 || z.Networks[0] != "192.0.2.128/25") {
			t.Fatalf("effective range: %+v", z)
		}
	}
	in.Version = result.Version
	in.ZoneNotes["inside"] = "Stale route revision"
	if _, err = f.svc.SaveSettings(ctx, 1, snap.InstanceID, in); !errors.Is(err, firemon.ErrConflict) {
		t.Fatalf("stale domain write: %v", err)
	}
	after, err := f.svc.Coverage(ctx, snap.InstanceID)
	if err != nil || after.Version != result.Version || after.ZoneNotes["inside"] != "Reviewed" {
		t.Fatalf("partial settings commit: %+v %v", after, err)
	}
	domains, err = f.svc.Domains(ctx)
	if err != nil || len(domains[0].IgnoredOwnershipRoutes) != 1 || domains[0].IgnoredOwnershipRoutes[0] != "0.0.0.0/0" {
		t.Fatalf("domain projection: %+v %v", domains, err)
	}
	in.DomainRoutes = nil
	in.SnapshotID++
	if _, err = f.svc.SaveSettings(ctx, 1, snap.InstanceID, in); !errors.Is(err, firemon.ErrConflict) {
		t.Fatalf("unexpected snapshot: %v", err)
	}
}

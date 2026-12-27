package fabric

import (
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	sdk "github.com/gatework/fabric"
	fabricdevice "github.com/gatework/fabric/device"
	"github.com/gatework/fabric/observation"
	"github.com/gatework/fabric/review"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/motor/internal/netops/device"
)

// parsed returns the configuration after the JSON round trip used by storage.
func parsed(t *testing.T, text string) *fabricdevice.Config {
	t.Helper()
	var sw fabricdevice.Switch
	if err := observation.Record(t.Context(), &sw, fabricdevice.DimConfig, text); err != nil || !sw.Configured() {
		t.Fatalf("parse observation: %v", err)
	}
	cfg := sw.Config
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg = nil
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestMatch(t *testing.T) {
	t.Parallel()
	rules := []compiledRule{
		{fabricID: 1, re: regexp.MustCompile(`(?i)^szx9-`)},
		{fabricID: 2, re: regexp.MustCompile(`(?i)^sha-`)},
		{fabricID: 2, re: regexp.MustCompile(`(?i)-lef0[12]$`)},
	}
	one, two := int64(1), int64(2)
	tests := []struct {
		name    string
		device  string
		fabric  *int64
		status  MemberStatus
		matches []int64
	}{
		{"single rule", "SZX9-LEF05", &one, StatusMatched, []int64{1}},
		{"two rules of one fabric", "SHA-LEF01", &two, StatusMatched, []int64{2}},
		{"rules of two fabrics", "SZX9-LEF01", nil, StatusConflict, []int64{1, 2}},
		{"no rule", "CKG-LEF09", nil, StatusUnmatched, []int64{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fabric, status, matches := match(rules, tt.device)
			if !sameID(fabric, tt.fabric) || status != tt.status {
				t.Fatalf("match(%q) = %v, %s; want %v, %s", tt.device, fabric, status, tt.fabric, tt.status)
			}
			if diff := cmp.Diff(tt.matches, matches); diff != "" {
				t.Fatalf("matches (-want +got):\n%s", diff)
			}
		})
	}
}

func TestParseEndpoint(t *testing.T) {
	t.Parallel()
	tests := []struct {
		keyword string
		want    endpointQuery
		wantErr bool
	}{
		{"0050.56BF.12AB", endpointQuery{mac: "0050.56bf.12ab"}, false},
		{"00:50:56:bf:12:ab", endpointQuery{mac: "0050.56bf.12ab"}, false},
		{"00-50-56-BF-12-AB", endpointQuery{mac: "0050.56bf.12ab"}, false},
		{"10.1.2.3", endpointQuery{prefix: netip.MustParsePrefix("10.1.2.3/32")}, false},
		{"10.1.2.9/24", endpointQuery{prefix: netip.MustParsePrefix("10.1.2.0/24")}, false},
		{"0050.56bf", endpointQuery{}, true},
		{"leaf01", endpointQuery{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.keyword, func(t *testing.T) {
			t.Parallel()
			got, err := parseEndpoint(tt.keyword)
			if (err != nil) != tt.wantErr || got != tt.want {
				t.Fatalf("parseEndpoint(%q) = %+v, %v; want %+v, error %t", tt.keyword, got, err, tt.want, tt.wantErr)
			}
		})
	}
}

func testLeaf(cfg *fabricdevice.Config) *fabricdevice.Switch {
	id := fabricdevice.Identity{Name: cfg.Hostname, Role: sdk.RoleLeaf, Region: "west", Mgmt: netip.MustParseAddr("10.0.0.7")}
	sw := &fabricdevice.Switch{Config: cfg, Identity: id}
	if cfg.Hostname == "LEAF-A" {
		sw.Mgmt = netip.MustParseAddr("10.0.0.1")
	}
	sw.Coverage = sw.Coverage.With(fabricdevice.DimConfig, evidence.StatusComplete)
	return sw
}

func TestTargetChange(t *testing.T) {
	t.Parallel()
	src := parsed(t, LeafConfig("LEAF-A", "10.10.0.1/24", true))
	gateway := ChangeSpec{SourceDeviceID: 1, Kind: kindSVIGateway, VNI: 10010}
	mapping := ChangeSpec{SourceDeviceID: 1, Kind: kindVLANVNI, VNI: 10010}
	tests := []struct {
		name   string
		spec   ChangeSpec
		target string
		want   string // ready, unchanged or a blocking reason
	}{
		{"gateway missing", gateway, LeafConfig("LEAF-B", "", true), groupReady},
		{"gateway present", gateway, LeafConfig("LEAF-B", "10.10.0.1/24", true), groupUnchanged},
		{"other gateway", gateway, LeafConfig("LEAF-B", "10.20.0.1/24", true), "gateway_conflict"},
		{"vlan not mapped", gateway, LeafConfig("LEAF-B", "", false), "vlan_mapping_missing"},
		{"mapping missing", mapping, LeafConfig("LEAF-B", "10.10.0.1/24", false), groupReady},
		{"mapping present", mapping, LeafConfig("LEAF-B", "10.10.0.1/24", true), groupUnchanged},
		{"ACL cannot be verified", ChangeSpec{Kind: kindSVIACL, Direction: "out", VNI: 10010}, LeafConfig("LEAF-B", "", true), "acl_verification_unsupported"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			values, err := review.NewSource(testLeaf(src), sdk.VNI(tt.spec.VNI))
			if err != nil {
				t.Fatal(err)
			}
			cfg := parsed(t, tt.target)
			target, err := review.PlanIncrement(t.Context(), review.Increment{Source: values, Kind: review.Kind(tt.spec.Kind), Target: testLeaf(cfg), Device: planDevice(device.Device{ID: 7, IP: "10.0.0.7", Name: "LEAF-B"}, platformNXOS), Created: time.Now()})
			if err != nil {
				t.Fatal(err)
			}
			got := string(target.Status)
			if got == groupBlocked {
				got = target.Reason
			}
			if got != tt.want {
				t.Fatalf("classification = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestBindPlan_BindsFingerprint(t *testing.T) {
	t.Parallel()
	before := parsed(t, LeafConfig("LEAF-B", "", true))
	src, err := review.NewSource(testLeaf(parsed(t, LeafConfig("LEAF-A", "10.10.0.1/24", true))), 10010)
	if err != nil {
		t.Fatal(err)
	}
	d := device.Device{ID: 7, IP: "10.0.0.7", Name: "LEAF-B"}
	target, err := review.PlanIncrement(t.Context(), review.Increment{Source: src, Kind: review.AddGateway, Target: testLeaf(before), Device: planDevice(d, platformNXOS), Created: time.Now()})
	if err != nil || target.Status != review.Ready {
		t.Fatalf("preview %v %v", target, err)
	}
	p, err := bindPlan(d, platformNXOS, int(target.VLAN), target.Plan)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"configure terminal", "interface Vlan10", "ip address 10.10.0.1/24", "end"}
	if diff := cmp.Diff(want, p.commands); diff != "" {
		t.Fatalf("commands (-want +got):\n%s", diff)
	}
	plan, err := decodePlan(ChangeTarget{DeviceID: d.ID, DeviceName: d.Name, DeviceIP: d.IP, Profile: platformNXOS, Plan: string(p.plan), PlanSHA256: p.planSHA256, ExpectedFingerprint: p.fingerprint, Commands: p.commands, Rollback: p.rollback})
	if err != nil {
		t.Fatal(err)
	}
	live := parsed(t, LeafConfig("LEAF-B", "", true))
	if err := review.Precheck(t.Context(), plan, live); err != nil {
		t.Fatalf("Precheck(unchanged live configuration) = %v", err)
	}
	drifted := parsed(t, LeafConfig("LEAF-B2", "", true))
	if err := review.Precheck(t.Context(), plan, drifted); !errors.Is(err, change.ErrDrifted) {
		t.Fatalf("Precheck(drifted) = %v", err)
	}
	after := parsed(t, LeafConfig("LEAF-B", "10.10.0.1/24", true))
	if err := review.Verify(t.Context(), plan, live, after); err != nil {
		t.Fatalf("verify applied configuration = %v", err)
	}
}

func TestEffectiveStatus(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	f := Fabric{RuntimeMinutes: 5, ConfigMinutes: 30}
	tests := []struct {
		name string
		obs  Observation
		want string
	}{
		{"fresh", Observation{Dimension: "nve_peers", Status: "complete", AttemptStatus: "complete", Data: json.RawMessage(`{"format":1}`), ObservedAt: now.Add(-9 * time.Minute)}, "complete"},
		{"stale runtime", Observation{Dimension: "nve_peers", Status: "complete", AttemptStatus: "complete", Data: json.RawMessage(`{"format":1}`), ObservedAt: now.Add(-11 * time.Minute)}, "partial"},
		{"configuration interval", Observation{Dimension: "configuration", Status: "complete", AttemptStatus: "complete", Data: json.RawMessage(`{"format":1}`), ObservedAt: now.Add(-50 * time.Minute)}, "complete"},
		{"last attempt failed", Observation{Dimension: "vpc", Status: "complete", AttemptStatus: "failed", Data: json.RawMessage(`{"format":1}`), ObservedAt: now}, "partial"},
		{"legacy facts", Observation{Dimension: "configuration", Status: "complete", AttemptStatus: "complete", Data: json.RawMessage(`{"records":[]}`), ObservedAt: now}, "not_requested"},
		{"failed stays failed", Observation{Dimension: "vpc", Status: "failed", AttemptStatus: "failed", ObservedAt: now}, "failed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := string(effectiveStatus(tt.obs, f, now)); got != tt.want {
				t.Fatalf("effectiveStatus() = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestSnapshotOutcome(t *testing.T) {
	t.Parallel()
	dims := []evidence.Dimension{fabricdevice.DimConfig, fabricdevice.DimVPC}
	obs := func(statuses ...evidence.Status) observationsByDimension {
		s := make(observationsByDimension, len(dims))
		for i, st := range statuses {
			s[dims[i]] = collectedDimension{status: st, issues: []evidence.Issue{{Code: "timeout"}}}
		}
		return s
	}
	tests := []struct {
		name     string
		snap     observationsByDimension
		want     TargetStatus
		wantCode string
	}{
		{"all complete", obs("complete", "complete"), TargetComplete, ""},
		{"one partial", obs("complete", "failed"), TargetPartial, "timeout"},
		{"nothing usable", obs("failed", "failed"), TargetFailed, "timeout"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, code := snapshotOutcome(tt.snap, dims)
			if got != tt.want || code != tt.wantCode {
				t.Fatalf("snapshotOutcome() = %s, %q; want %s, %q", got, code, tt.want, tt.wantCode)
			}
		})
	}
}

func TestSegmentConsistencyRequiresEveryLeaf(t *testing.T) {
	t.Parallel()
	devices := []SegmentDevice{{DeviceID: 1, Role: "leaf", Complete: true}, {DeviceID: 2, Role: "leaf", Complete: true}, {DeviceID: 3, Role: "border"}}
	cells := []SegmentCell{{DeviceID: 1, VRF: "tenant"}, {DeviceID: 2, VRF: "tenant"}}
	if result := consistent(cells, devices); result == nil || !*result {
		t.Fatalf("complete matching leaves with an unobserved border = %v", result)
	}
	devices = append(devices, SegmentDevice{DeviceID: 4, Role: "leaf"})
	if result := consistent(cells, devices); result != nil {
		t.Fatalf("unobserved required leaf gave a conclusion %v", *result)
	}
	cells[1].VRF = "other"
	if result := consistent(cells, devices); result == nil || *result {
		t.Fatalf("observed mismatch and unobserved leaf = %v", result)
	}
	if result := consistent(cells[:1], devices); result == nil || *result {
		t.Fatalf("VNI absent on a fully observed leaf = %v", result)
	}
}

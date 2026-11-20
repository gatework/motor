package fabric

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	vxlan "github.com/gatework/go-vxlan"
	vchange "github.com/gatework/go-vxlan/change"
	vfabric "github.com/gatework/go-vxlan/fabric"
	"github.com/gatework/go-vxlan/vendors/nxos"

	"github.com/gatework/motor/internal/netops/device"
)

// parsed returns the configuration record of text after the JSON round
// trip that storage applies, and its typed model.
func parsed(t *testing.T, text string) (vxlan.Record, *vfabric.Configuration) {
	t.Helper()
	o := nxos.ParseConfig(text, true)
	if o.Status != "complete" || len(o.Records) != 1 {
		t.Fatalf("ParseConfig() status %s with %d records", o.Status, len(o.Records))
	}
	raw, err := json.Marshal(o.Records[0])
	if err != nil {
		t.Fatal(err)
	}
	rec, cfg, err := decodeConfiguration(raw)
	if err != nil {
		t.Fatal(err)
	}
	return rec, cfg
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
		{"0050.56BF.12AB", endpointQuery{mac: "005056bf12ab"}, false},
		{"00:50:56:bf:12:ab", endpointQuery{mac: "005056bf12ab"}, false},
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

func TestTargetChange(t *testing.T) {
	t.Parallel()
	_, src := parsed(t, LeafConfig("LEAF-A", "10.10.0.1/24", true))
	gateway := ChangeSpec{SourceDeviceID: 1, Kind: string(vchange.KindSVIGateway), VNI: 10010}
	mapping := ChangeSpec{SourceDeviceID: 1, Kind: string(vchange.KindVLANVNI), VNI: 10010}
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
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			values, err := deriveSource(src, tt.spec)
			if err != nil {
				t.Fatal(err)
			}
			_, cfg := parsed(t, tt.target)
			c, vlan, reason := targetChange(cfg, tt.spec, values)
			got := reason
			switch {
			case c == nil:
			case c.Satisfied(cfg) == nil:
				got = groupUnchanged
			case c.Validate() == nil && c.Eligible(cfg) == nil:
				got = groupReady
			default:
				got = ineligibleReason(cfg, tt.spec, values, vlan)
			}
			if got != tt.want {
				t.Fatalf("classification = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestBindPlan_BindsFingerprint(t *testing.T) {
	t.Parallel()
	before, cfg := parsed(t, LeafConfig("LEAF-B", "", true))
	c := vchange.SVIGateway{VLAN: 10, VNI: 10010, VRF: "tenant", Address: "10.10.0.1/24"}
	if err := c.Eligible(cfg); err != nil {
		t.Fatal(err)
	}
	p, err := bindPlan(device.Device{ID: 7, IP: "10.0.0.7", Name: "LEAF-B"}, platformNXOS, 10, before, c)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"configure terminal", "interface Vlan10", "  ip address 10.10.0.1/24", "end"}
	if diff := cmp.Diff(want, p.commands); diff != "" {
		t.Fatalf("commands (-want +got):\n%s", diff)
	}
	plan, err := vchange.NewExecutionPlan(p.plan, planItem)
	if err != nil {
		t.Fatal(err)
	}
	live := nxos.ParseConfig(LeafConfig("LEAF-B", "", true), true).Records[0]
	if err := plan.CheckBefore(live); err != nil {
		t.Fatalf("CheckBefore(unchanged live configuration) = %v", err)
	}
	drifted := nxos.ParseConfig(LeafConfig("LEAF-B2", "", true), true).Records[0]
	if err := plan.CheckBefore(drifted); err == nil {
		t.Fatal("CheckBefore accepted a drifted configuration")
	}
	after := nxos.ParseConfig(LeafConfig("LEAF-B", "10.10.0.1/24", true), true).Records[0]
	if _, err := plan.CheckAfter(live, after); err != nil {
		t.Fatalf("CheckAfter(applied) = %v", err)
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
		{"fresh", Observation{Dimension: "nve_peers", Status: "complete", AttemptStatus: "complete", ObservedAt: now.Add(-9 * time.Minute)}, "complete"},
		{"stale runtime", Observation{Dimension: "nve_peers", Status: "complete", AttemptStatus: "complete", ObservedAt: now.Add(-11 * time.Minute)}, "partial"},
		{"configuration interval", Observation{Dimension: "configuration", Status: "complete", AttemptStatus: "complete", ObservedAt: now.Add(-50 * time.Minute)}, "complete"},
		{"last attempt failed", Observation{Dimension: "vpc", Status: "complete", AttemptStatus: "failed", ObservedAt: now}, "partial"},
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
	dims := []string{"configuration", "vpc"}
	obs := func(statuses ...string) vxlan.Snapshot {
		s := vxlan.Snapshot{Dimensions: map[string]vxlan.Observation{
			"collection": {Status: "partial", Issues: []vxlan.Record{{"code": "timeout"}}},
		}}
		for i, st := range statuses {
			s.Dimensions[dims[i]] = vxlan.Observation{Status: st}
		}
		return s
	}
	tests := []struct {
		name     string
		snap     vxlan.Snapshot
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

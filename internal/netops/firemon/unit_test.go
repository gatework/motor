package firemon

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	fm "github.com/gatework/firemon"
	finv "github.com/gatework/firemon/inventory"

	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/netops/v2/set/ipset"
)

func readConfig(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRangeFormat(t *testing.T) {
	t.Parallel()
	tests := []struct{ in, want string }{
		{"192.0.2.10", "192.0.2.10"},
		{"192.0.2.0/24", "192.0.2.0/24"},
		{"192.0.2.7/24", "192.0.2.0/24"},
		{"192.0.2.1-192.0.2.9", "192.0.2.1-192.0.2.9"},
		{"0.0.0.0/0", "0.0.0.0/0"},
		{"2001:db8::/64", "2001:db8::/64"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			t.Parallel()
			r, err := ipset.ParseRange(tt.in)
			if err != nil {
				t.Fatal(err)
			}
			if got := r.String(); got != tt.want {
				t.Fatalf("ipset.ParseRange(%q).String() = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
	for _, bad := range []string{"", "x", "192.0.2.9-192.0.2.1", "300.0.0.1/8", "any", "fe80::1%en0", "192.0.2.1,192.0.2.2"} {
		if _, err := ipset.ParseRange(bad); err == nil {
			t.Errorf("ipset.ParseRange(%q) succeeded", bad)
		}
	}
}

func TestInferVendor(t *testing.T) {
	t.Parallel()
	tests := []struct {
		d    device.Device
		want string
	}{
		{device.Device{Vendor: "Juniper Networks", Model: "SRX345"}, ""},
		{device.Device{Vendor: "Palo Alto Networks", OS: "PAN-OS"}, "paloalto"},
		{device.Device{Vendor: "Fortinet", Model: "FortiGate-100F"}, ""},
		{device.Device{Vendor: "Hillstone"}, "hillstone"},
		{device.Device{Vendor: "Huawei", Model: "USG6550"}, ""},
		{device.Device{Vendor: "Cisco", OS: "asa"}, ""},
		{device.Device{Vendor: "Cisco", OS: "ios"}, ""},
	}
	for _, tt := range tests {
		if got := inferVendor(tt.d); got != tt.want {
			t.Errorf("inferVendor(%+v) = %q, want %q", tt.d, got, tt.want)
		}
	}
}

func TestSplitRows(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		text string
		want []Row
	}{
		{"tsv with header", "源地址\t目的地址\t服务\n192.0.2.10, 192.0.2.11\t198.51.100.20\t443\n", []Row{
			{Source: "192.0.2.10, 192.0.2.11", Destination: "198.51.100.20", Service: "443"},
		}},
		{"csv quoted", "\"192.0.2.10,192.0.2.11\",198.51.100.20,udp/53,dns\n", []Row{
			{Source: "192.0.2.10,192.0.2.11", Destination: "198.51.100.20", Service: "udp/53", Notes: "dns"},
		}},
		{"short row", "192.0.2.10,198.51.100.20\n", []Row{{Source: "192.0.2.10", Destination: "198.51.100.20"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := splitRows(tt.text, nil)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Fatalf("splitRows() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestNormalizeRows(t *testing.T) {
	t.Parallel()
	got, err := normalizeRows(t.Context(), []Row{
		{Key: "a", Source: "192.0.2.10, 192.0.2.11", Destination: "198.51.100.0/24", Service: "443 udp/53"},
		{Key: "b", Source: "192.0.2.300", Destination: "198.51.100.1", Service: "80"},
		{Key: "c", Source: "192.0.2.1", Destination: "198.51.100.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("normalizeRows() = %d rows", len(got))
	}
	want := NormalizedRow{
		Key: "a", Source: "192.0.2.10, 192.0.2.11", Destination: "198.51.100.0/24", Service: "443 udp/53",
		Status:  "ok",
		Sources: []string{"192.0.2.10/31"}, Destinations: []string{"198.51.100.0/24"},
		Services: []string{"tcp/443", "udp/53"},
	}
	if diff := cmp.Diff(want, got[0]); diff != "" {
		t.Errorf("row a mismatch (-want +got):\n%s", diff)
	}
	if got[1].Status != "invalid" || got[1].Error == nil || got[1].Error.Field != "src" {
		t.Errorf("row b = %+v, want invalid src", got[1])
	}
	if got[2].Status != "ok" || !slices.Equal(got[2].Services, []string{"any"}) {
		t.Errorf("row c = %+v, want any service", got[2])
	}
}

func TestProject(t *testing.T) {
	t.Parallel()
	inst := Instance{ID: 7, Vendor: "hillstone"}
	fw, err := parseConfig(t.Context(), inst, readConfig(t, "hillstone.cfg"), DefaultMaxConfigBytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(fw.Config().Diagnostics) > 0 {
		t.Fatalf("graph incomplete: %v", fw.Config().Diagnostics)
	}
	p, err := project(fw)
	if err != nil {
		t.Fatal(err)
	}
	wantCounts := map[Kind]int{KindZone: 2, KindInterface: 2, KindAddress: 2, KindService: 1, KindRule: 1}
	for k, n := range wantCounts {
		if p.counts[k] != n {
			t.Errorf("counts[%s] = %d, want %d", k, p.counts[k], n)
		}
	}
	var roles []string
	for _, r := range p.refs {
		if r.from.kind == KindRule {
			roles = append(roles, r.role+":"+string(r.to.kind)+":"+r.to.id)
		}
	}
	slices.Sort(roles)
	wantRoles := []string{"destination:address:public", "from_zone:zone:inside", "service:service:http", "source:address:client", "to_zone:zone:outside"}
	if diff := cmp.Diff(wantRoles, roles); diff != "" {
		t.Errorf("rule refs mismatch (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]string{"192.0.2.0/24"}, p.zoneNetworks["inside"]); diff != "" {
		t.Errorf("inside networks mismatch (-want +got):\n%s", diff)
	}
	if !slices.Contains(p.networks, "198.51.100.0/24") {
		t.Errorf("networks = %v", p.networks)
	}
}

func TestParseConfig_Errors(t *testing.T) {
	t.Parallel()
	inst := Instance{ID: 1, Vendor: "hillstone"}
	if _, err := parseConfig(t.Context(), inst, "  ", 100); !errors.Is(err, ErrConfigEmpty) {
		t.Errorf("empty = %v", err)
	}
	if _, err := parseConfig(t.Context(), inst, strings.Repeat("x", 101), 100); !errors.Is(err, ErrConfigTooLarge) {
		t.Errorf("large = %v", err)
	}
	if _, err := parseConfig(t.Context(), Instance{ID: 1, Vendor: "cisco"}, "x", 100); !errors.Is(err, ErrVendor) {
		t.Errorf("vendor = %v", err)
	}
}

func TestProjectAndVerifyNAT(t *testing.T) {
	t.Parallel()
	fw, err := parseConfig(t.Context(), Instance{Vendor: "hillstone"}, readConfig(t, "hillstone.cfg"), DefaultMaxConfigBytes)
	if err != nil {
		t.Fatal(err)
	}
	cfg := fw.Config()
	client, public := fm.NamedAddress("client"), fm.NamedAddress("public")
	cfg.StaticMappings = []fm.StaticMappingSpec{{ID: "10", Real: client, Mapped: public}}
	cfg.NATRules = []fm.NATRuleSpec{{
		ID: "20", Source: []fm.AddressRef{client},
		TranslatedSource: fm.Translation{Mode: fm.TranslationModeAddress, Addresses: []fm.AddressRef{public}},
	}}
	base, err := fm.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p, err := project(base)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []objectKey{{KindStaticNAT, "10"}, {KindDynamicNAT, "20"}} {
		if p.counts[key.kind] != 1 {
			t.Errorf("%s count = %d, want 1", key.kind, p.counts[key.kind])
		}
		for _, address := range []string{"client", "public"} {
			ref := pendingRef{key, objectKey{KindAddress, address}, "uses"}
			if !slices.Contains(p.refs, ref) {
				t.Errorf("missing NAT reference %+v", ref)
			}
		}
	}
	if !sameNAT(base, base) {
		t.Fatal("identical NAT rejected")
	}
	for _, kind := range []Kind{KindStaticNAT, KindDynamicNAT} {
		changed := base.Config()
		if kind == KindStaticNAT {
			changed.StaticMappings[0].Disabled = true
		} else {
			changed.NATRules[0].Disabled = true
		}
		next, err := fm.Compile(changed)
		if err != nil {
			t.Fatal(err)
		}
		if sameNAT(base, next) {
			t.Errorf("%s change was accepted", kind)
		}
	}
}

func TestAnalyzeAndDesignOffline(t *testing.T) {
	t.Parallel()
	fw, err := parseConfig(t.Context(), Instance{ID: 1, Vendor: "paloalto"}, readConfig(t, "panos.set"), DefaultMaxConfigBytes)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := finv.New([]finv.Member{{Name: "fw-1", Firewall: fw, DeclaredRole: finv.RoleActive}}, finv.Options{})
	if err != nil {
		t.Fatal(err)
	}
	i := &inventory{native: engine, names: map[int64]string{1: "lab"}, basis: map[int64]int64{1: 11}, scopes: map[int64]scope{1: {all: true, origin: "all"}}}
	rows := []Row{{Key: "web", Source: "192.0.2.10", Destination: "198.51.100.20", Service: "443"},
		{Key: "ssh", Source: "192.0.2.10", Destination: "198.51.100.30", Service: "22"},
		{Key: "invalid", Source: "192.0.2.300", Destination: "198.51.100.30", Service: "22"}}
	results, gaps, err := evaluateRows(t.Context(), rows, i, true)
	if err != nil {
		t.Fatal(err)
	}
	if sum := summarize(results); sum.Allowed != 1 || sum.Denied != 1 || sum.Invalid != 1 || len(gaps) != 1 {
		t.Fatalf("summary=%+v gaps=%+v results=%+v", sum, gaps, results)
	}
	analysis, unused, err := evaluateRows(t.Context(), rows, i, false)
	if err != nil || len(unused) != 0 {
		t.Fatalf("evaluate without collecting gaps: gaps=%+v err=%v", unused, err)
	}
	if diff := cmp.Diff(results, analysis); diff != "" {
		t.Fatalf("analysis changed when omitting gaps (-want +got):\n%s", diff)
	}
	ds, err := designRows(t.Context(), results[:2], gaps, i, time.Now())
	if err != nil || !ds.Verified || len(ds.Devices) != 1 || ds.Devices[0].Plan == nil || !ds.Devices[0].Plan.Proof.NATUnchanged {
		t.Fatalf("design=%+v errors=%v", ds, err)
	}
	i.incomplete = []int64{2}
	results, gaps, err = evaluateRows(t.Context(), rows[:2], i, true)
	if err != nil || len(gaps) != 0 || results[0].Verdict != VerdictUnknown || results[1].Verdict != VerdictUnknown {
		t.Fatalf("partial inventory: %+v gaps=%v err=%v", results, gaps, err)
	}
}

func TestScope(t *testing.T) {
	t.Parallel()
	snap := Snapshot{Networks: []string{"192.0.2.0/24", "198.51.100.0/24"}, ZoneNetworks: mustJSON(map[string][]string{
		"inside": {"192.0.2.0/24"}, "outside": {"198.51.100.0/24"},
	})}
	tests := []struct {
		name   string
		inst   Instance
		origin string
		nets   []string
	}{
		{"all", Instance{}, "all", []string{"192.0.2.0/24", "198.51.100.0/24"}},
		{"zones", Instance{ProtectedZones: []string{"inside"}}, "zones", []string{"192.0.2.0/24"}},
		{"networks", Instance{ProtectedNetworks: []string{"10.0.0.0/8"}, ProtectedZones: []string{"outside"}}, "networks", []string{"10.0.0.0/8", "198.51.100.0/24"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			sc := newScope(tt.inst, snap)
			if sc.origin != tt.origin {
				t.Errorf("origin = %s, want %s", sc.origin, tt.origin)
			}
			if diff := cmp.Diff(tt.nets, formatRanges(sc.networks.Ranges())); diff != "" {
				t.Errorf("networks mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func FuzzParseRange(f *testing.F) {
	for _, s := range []string{"192.0.2.1", "192.0.2.0/24", "192.0.2.1-192.0.2.9", "::1", "x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r, err := ipset.ParseRange(s)
		if err != nil {
			return
		}
		back, err := ipset.ParseRange(r.String())
		if err != nil {
			t.Fatalf("round trip of %q: %v", s, err)
		}
		if back != r {
			t.Fatalf("round trip of %q = %v, want %v", s, back, r)
		}
	})
}

func TestPastedColumns(t *testing.T) {
	notes := 0
	rows, err := splitRows("web,10.1.1.1,10.2.2.2,80", &Columns{Source: 1, Destination: 2, Service: 3, Notes: &notes})
	if err != nil || len(rows) != 1 || rows[0].Notes != "web" || rows[0].Service != "80" {
		t.Fatalf("mapped rows = %v, %v", rows, err)
	}
	_, err = splitRows("bad", &Columns{Source: -1, Destination: 1, Service: 2})
	if err == nil {
		t.Fatal("accepted negative column")
	}
}

func TestHillstoneDraftRendersVerifiedGap(t *testing.T) {
	config := readConfig(t, "hillstone.cfg")
	fw, err := parseConfig(t.Context(), Instance{Vendor: "hillstone"}, config, DefaultMaxConfigBytes)
	if err != nil {
		t.Fatal(err)
	}
	native, err := finv.New([]finv.Member{{Name: "fw-1", Firewall: fw, DeclaredRole: finv.RoleActive}}, finv.Options{})
	if err != nil {
		t.Fatal(err)
	}
	i := &inventory{native: native, names: map[int64]string{1: "stone"}, basis: map[int64]int64{1: 1}, revisions: map[int64]string{1: "archive"}, scopes: map[int64]scope{1: {all: true}}}
	rows, gaps, err := evaluateRows(t.Context(), []Row{{Source: "192.0.2.10", Destination: "198.51.100.30", Service: "22"}}, i, true)
	if err != nil || len(gaps) != 1 {
		t.Fatalf("analysis=%+v gaps=%+v err=%v", rows, gaps, err)
	}
	result, err := designRows(t.Context(), rows, gaps, i, time.Now())
	if err != nil || !result.Verified || len(result.Devices) != 1 {
		t.Fatalf("draft=%+v err=%v", result, err)
	}
	d := result.Devices[0]
	if d.Revision != "archive" || d.Plan == nil || !d.Plan.Verified || len(d.Plan.Commands) == 0 || len(d.Plan.Rollback) == 0 {
		t.Fatalf("draft=%+v plan=%+v", d, d.Plan)
	}
	runner := Runner{svc: &Service{cfg: Config{MaxConfigBytes: DefaultMaxConfigBytes}}}
	change := ReviewedChange{Vendor: "hillstone", Baseline: d.Plan.Proof.BaseDigest, Expected: d.Plan.Proof.ResultDigest}
	if err := runner.CheckConfiguration(t.Context(), change, config, false); err != nil {
		t.Fatalf("reading the reviewed baseline: %v", err)
	}
	if err := runner.CheckConfiguration(t.Context(), change, config, true); !errors.Is(err, errUnverified) {
		t.Fatalf("reading the unchanged configuration after the write: %v", err)
	}
	post := config + strings.Join(d.Plan.Commands, "\n") + "\n"
	if err := runner.CheckConfiguration(t.Context(), change, post, true); err != nil {
		t.Fatalf("reading the rendered change: %v", err)
	}
}

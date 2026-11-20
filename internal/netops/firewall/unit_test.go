package firewall

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/gatework/firemon/flow"
	"github.com/gatework/firemon/operations"
	"github.com/gatework/firemon/snapshot"

	"github.com/gatework/motor/internal/netops/device"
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
			r, err := parseRange(tt.in)
			if err != nil {
				t.Fatal(err)
			}
			if got := formatRange(r); got != tt.want {
				t.Fatalf("formatRange(parseRange(%q)) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
	for _, bad := range []string{"", "x", "192.0.2.9-192.0.2.1", "300.0.0.1/8"} {
		if _, err := parseRange(bad); err == nil {
			t.Errorf("parseRange(%q) succeeded", bad)
		}
	}
}

func TestFormatService(t *testing.T) {
	t.Parallel()
	all := flow.Interval{High: 65535}
	b := flow.Interval{High: 255}
	tests := []struct {
		name                        string
		proto, sport, dport, ty, co flow.Interval
		want                        string
	}{
		{"any", b, all, all, b, b, "any"},
		{"tcp port", flow.Interval{Low: 6, High: 6}, all, flow.Interval{Low: 443, High: 443}, b, b, "tcp/443"},
		{"udp sport", flow.Interval{Low: 17, High: 17}, flow.Interval{Low: 1000, High: 1001}, flow.Interval{Low: 53, High: 53}, b, b, "udp/53 sport 1000-1001"},
		{"icmp echo", flow.Interval{Low: 1, High: 1}, all, all, flow.Interval{Low: 8, High: 8}, flow.Interval{}, "icmp 8/0"},
		{"gre", flow.Interval{Low: 47, High: 47}, all, all, b, b, "ip/47"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := formatService(tt.proto, tt.sport, tt.dport, tt.ty, tt.co); got != tt.want {
				t.Fatalf("formatService() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestInferVendor(t *testing.T) {
	t.Parallel()
	tests := []struct {
		d    device.Device
		want string
	}{
		{device.Device{Vendor: "Juniper Networks", Model: "SRX345"}, "srx"},
		{device.Device{Vendor: "Palo Alto Networks", OS: "PAN-OS"}, "paloalto"},
		{device.Device{Vendor: "Fortinet", Model: "FortiGate-100F"}, "fortinet"},
		{device.Device{Vendor: "Hillstone"}, "hillstone"},
		{device.Device{Vendor: "Huawei", Model: "USG6550"}, "huawei"},
		{device.Device{Vendor: "Cisco", OS: "asa"}, "asa"},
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
			got, err := splitRows(tt.text)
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
	fw, err := parseConfig(t.Context(), inst, readConfig(t, "hillstone.cfg"), true, nil, DefaultMaxConfigBytes)
	if err != nil {
		t.Fatal(err)
	}
	if !fw.Complete() {
		t.Fatalf("graph incomplete: %v", fw.Diagnostics())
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
	if _, err := parseConfig(t.Context(), inst, "  ", true, nil, 100); !errors.Is(err, ErrConfigEmpty) {
		t.Errorf("empty = %v", err)
	}
	if _, err := parseConfig(t.Context(), inst, strings.Repeat("x", 101), true, nil, 100); !errors.Is(err, ErrConfigTooLarge) {
		t.Errorf("large = %v", err)
	}
	if _, err := parseConfig(t.Context(), Instance{ID: 1, Vendor: "cisco"}, "x", true, nil, 100); !errors.Is(err, ErrVendor) {
		t.Errorf("vendor = %v", err)
	}
}

// offlineInventory parses config for instance 1 and archives it.
func offlineInventory(t *testing.T, vendor, name string, inst Instance) *inventory {
	t.Helper()
	ctx := context.Background()
	inst.ID, inst.Vendor = 1, vendor
	fw, err := parseConfig(ctx, inst, readConfig(t, name), true, nil, DefaultMaxConfigBytes)
	if err != nil {
		t.Fatal(err)
	}
	store, err := snapshot.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rev, err := store.Archive(ctx, fw)
	if err != nil {
		t.Fatal(err)
	}
	p, err := project(fw)
	if err != nil {
		t.Fatal(err)
	}
	snap := Snapshot{ID: 11, Networks: p.networks, ZoneNetworks: mustJSON(p.zoneNetworks)}
	return &inventory{
		zones: map[int64]map[string][]flow.AddressRange{1: zoneRanges(snap)},
		store: store, names: map[int64]string{1: "lab"}, basis: map[int64]int64{1: 11},
		scopes: map[int64]scope{1: newScope(inst, snap)},
		manifest: snapshot.Manifest{
			Version: 1, Generation: 1, Reservations: map[string]snapshot.Reservation{},
			Devices: map[string]snapshot.Head{deviceKey(1): {
				Revision: rev, SemanticDigest: fw.SemanticDigest(), SourceDigest: fw.Metadata().SourceDigest,
				Complete: true, LocationComplete: true, Generation: 1,
			}},
		},
	}
}

func TestAnalyzeAndDesignOffline(t *testing.T) {
	t.Parallel()
	inv := offlineInventory(t, "srx", "srx.set", Instance{})
	rows := []Row{
		{Key: "web", Source: "192.0.2.10", Destination: "198.51.100.20", Service: "443"},
		{Key: "ssh", Source: "192.0.2.10", Destination: "198.51.100.30", Service: "22"},
		{Key: "bad", Source: "nope", Destination: "198.51.100.30", Service: "22"},
	}
	searcher, err := operations.NewSearcher(operations.SearcherOptions{Store: inv})
	if err != nil {
		t.Fatal(err)
	}
	report, err := searcher.Query(t.Context(), operations.BatchRequest{Requests: accessRequests(rows)})
	if err != nil {
		t.Fatal(err)
	}
	results, gaps := condense(rows, report, inv)
	got := map[string]string{}
	for _, r := range results {
		got[r.Key] = r.Verdict
	}
	want := map[string]string{"web": VerdictAllowed, "ssh": VerdictDenied, "bad": VerdictInvalid}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("verdicts mismatch (-want +got):\n%s\nresult: %+v", diff, results)
	}
	if len(gaps) == 0 || gaps[0].RowKey != "ssh" || gaps[0].FromZone != "inside" || gaps[0].ToZone != "outside" {
		t.Fatalf("gaps = %+v", gaps)
	}
	if s := summarize(results); s.Allowed != 1 || s.Denied != 1 || s.Invalid != 1 {
		t.Errorf("summary = %+v", s)
	}

	designer, err := operations.NewBatchDesigner(operations.BatchDesignerOptions{Store: inv})
	if err != nil {
		t.Fatal(err)
	}
	requests, err := designRequests(gaps)
	if err != nil {
		t.Fatal(err)
	}
	designed, err := designer.Design(t.Context(), operations.BatchRequest{Requests: requests})
	if err != nil {
		t.Fatal(err)
	}
	dr := draftResult(gaps, designed, inv)
	if len(dr.Devices) != 1 || dr.Devices[0].Plan == nil || !dr.Devices[0].Plan.Verified {
		t.Fatalf("draft = %+v", dr)
	}
	if !slices.ContainsFunc(dr.Devices[0].Plan.Commands, func(c string) bool { return strings.Contains(c, "then permit") }) {
		t.Errorf("commands = %v", dr.Devices[0].Plan.Commands)
	}
	if dr.Devices[0].Inputs[0].Disposition != "accepted" || dr.Devices[0].Changes[0].Kind != "create_rule" {
		t.Errorf("device = %+v", dr.Devices[0])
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
		r, err := parseRange(s)
		if err != nil {
			return
		}
		back, err := parseRange(formatRange(r))
		if err != nil {
			t.Fatalf("round trip of %q: %v", s, err)
		}
		if back != r {
			t.Fatalf("round trip of %q = %v, want %v", s, back, r)
		}
	})
}

func TestReversePath(t *testing.T) {
	t.Parallel()
	zones := map[string][]flow.AddressRange{
		"inside":  parseRanges([]string{"192.0.2.0/24"}),
		"dmz":     parseRanges([]string{"192.0.2.128/25"}),
		"outside": parseRanges([]string{"0.0.0.0/0"}),
	}
	tests := []struct {
		from, src string
		want      bool
	}{
		{"inside", "192.0.2.10", true},
		{"outside", "192.0.2.10", false},
		{"dmz", "192.0.2.200", true},
		{"inside", "192.0.2.200", false},
		{"outside", "203.0.113.5", true},
		{"inside", "2001:db8::1", true}, // no zone knows it: not ruled out
	}
	for _, tt := range tests {
		r, _ := parseRange(tt.src)
		if got := reversePath(zones, tt.from, r); got != tt.want {
			t.Errorf("reversePath(%s, %s) = %t, want %t", tt.from, tt.src, got, tt.want)
		}
	}
}

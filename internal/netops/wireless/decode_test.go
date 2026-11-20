package wireless

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	gowireless "github.com/gatework/go-wireless"
	"github.com/gatework/go-wireless/collect"
	"github.com/gatework/go-wireless/vendors"
	"github.com/gatework/go-wireless/wlan"
)

// h3cOutputs answers the H3C collection commands from testdata.
func h3cOutputs(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{"screen-length disable": ""}
	for cmd, file := range map[string]string{
		"display wlan ap all verbose":  "h3c-aps.txt",
		"display wlan bss all verbose": "h3c-bsses.txt",
		"display wlan client verbose":  "h3c-clients.txt",
	} {
		b, err := os.ReadFile("testdata/" + file)
		if err != nil {
			t.Fatal(err)
		}
		out[cmd] = string(b)
	}
	return out
}

// fakeSession answers commands from a fixed table; an unknown command is
// rejected by the device.
type fakeSession struct{ outputs map[string]string }

func (s fakeSession) State(context.Context) (bool, error) { return true, nil }

func (s fakeSession) Execute(_ context.Context, command string) (collect.Receipt, error) {
	body, ok := s.outputs[command]
	return collect.NewReceipt(collect.ReceiptOptions{
		Command: command, Raw: body, Body: body, Attempted: true, Steps: 1, Success: ok,
		Failure: map[bool]*gowireless.FailureError{false: gowireless.NewFailure("command_failed", "execute")}[ok],
	}), nil
}

func snapshotOf(t *testing.T, platform string, outputs map[string]string, dims []string) gowireless.Snapshot {
	t.Helper()
	p, err := vendors.NewBuiltinRegistry().Fetch(platform, "")
	if err != nil {
		t.Fatal(err)
	}
	want := make([]gowireless.Dimension, 0, len(dims))
	for _, d := range dims {
		want = append(want, gowireless.Dimension(d))
	}
	snap, err := collect.NewCollector(collect.CollectorOptions{Clock: time.Now}).Collect(t.Context(), collect.Request{
		Target: gowireless.Record{"host": "192.0.2.1"}, Profile: p, ConnectorPlatform: p.ConnectorPlatform(),
		Dimensions: want,
		Open: func(ctx context.Context, run func(collect.Session) error) error {
			return run(fakeSession{outputs: outputs})
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func TestDecode_H3C(t *testing.T) {
	t.Parallel()
	dims := []string{DimAccessPoints, DimRadios, DimBSSes, DimClients}
	o, err := decode(snapshotOf(t, "h3c", h3cOutputs(t), dims), dims, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := o.status(); got != CollectionSucceeded {
		t.Fatalf("status() = %s, results %+v", got, o.results)
	}
	type ap struct{ Name, Status, IP string }
	var aps []ap
	for _, a := range o.accessPoints(1) {
		aps = append(aps, ap{a.Name, a.Status, a.ManagementIP})
	}
	if diff := cmp.Diff([]ap{{"AP-LAB", "online", "192.0.2.7"}, {"AP-HALL", "offline", "192.0.2.8"}}, aps); diff != "" {
		t.Errorf("access points (-want +got):\n%s", diff)
	}
	type radio struct{ AP, Band, Admin string }
	var radios []radio
	for _, r := range o.radios(1) {
		radios = append(radios, radio{r.APName, r.Band, r.AdminStatus})
	}
	if diff := cmp.Diff([]radio{{"AP-LAB", "6GHz", "Up"}, {"AP-HALL", "5GHz", "Down"}}, radios); diff != "" {
		t.Errorf("radios (-want +got):\n%s", diff)
	}
	var vlans []int
	for _, b := range o.bsses(1) {
		vlans = append(vlans, *b.VLAN)
	}
	if diff := cmp.Diff([]int{120, 121}, vlans); diff != "" {
		t.Errorf("bss vlans (-want +got):\n%s", diff)
	}
	clients := o.clients(1)
	if len(clients) != 2 || clients[0].MAC != "02:00:00:00:01:01" || clients[0].SSID != "Office" || clients[1].APName != "AP-GONE" {
		t.Errorf("clients = %+v", clients)
	}
}

func TestDecode_Outcomes(t *testing.T) {
	t.Parallel()
	all := h3cOutputs(t)
	noClients := h3cOutputs(t)
	delete(noClients, "display wlan client verbose")
	tests := []struct {
		name        string
		platform    string
		outputs     map[string]string
		dims        []string
		unsupported []string
		want        CollectionStatus
		results     map[string]string
	}{
		{"every dimension complete", "h3c", all, []string{DimAccessPoints, DimClients}, nil, CollectionSucceeded,
			map[string]string{DimAccessPoints: "complete", DimClients: "complete"}},
		{"a rejected command is partial", "h3c", noClients, []string{DimAccessPoints, DimClients}, nil, CollectionPartial,
			map[string]string{DimAccessPoints: "complete", DimClients: "failed"}},
		{"unsupported dimensions do not fail the rest", "h3c", all, []string{DimAccessPoints}, []string{DimRadios}, CollectionSucceeded,
			map[string]string{DimAccessPoints: "complete", DimRadios: "unsupported"}},
		{"nothing answered", "h3c", map[string]string{}, []string{DimClients}, nil, CollectionFailed,
			map[string]string{DimClients: "failed"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			o, err := decode(snapshotOf(t, tt.platform, tt.outputs, tt.dims), tt.dims, tt.unsupported)
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]string{}
			for _, r := range o.results {
				got[r.Dimension] = r.Status
			}
			if o.status() != tt.want {
				t.Errorf("status() = %s, want %s", o.status(), tt.want)
			}
			if diff := cmp.Diff(tt.results, got); diff != "" {
				t.Errorf("results (-want +got):\n%s", diff)
			}
			if tt.want == CollectionFailed && o.errorCode() == "" {
				t.Error("failed collection without error code")
			}
		})
	}
}

func TestNumber(t *testing.T) {
	t.Parallel()
	small, huge := json.Number("42"), json.Number("99999999999999999999999")
	tests := []struct {
		name string
		in   *wlan.Number
		want *int64
	}{
		{"unknown", nil, nil},
		{"fits", &small, new(int64(42))},
		{"beyond int64 stays unknown", &huge, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if diff := cmp.Diff(tt.want, number(tt.in)); diff != "" {
				t.Errorf("number() (-want +got):\n%s", diff)
			}
		})
	}
}

func TestTally(t *testing.T) {
	t.Parallel()
	rows := []healthRow{{A: "Run", B: "true", N: 3}, {A: "Idle", B: "true", N: 1}, {A: "Run", B: "false", N: 2}}
	tests := []struct {
		name    string
		current bool
		want    CheckResult
	}{
		{"current evidence", true, CheckResult{Check: "c", Dimension: "d", Healthy: 3, Affected: 1, Unknown: 2}},
		{"stale evidence is unknown", false, CheckResult{Check: "c", Dimension: "d", Unknown: 6}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if diff := cmp.Diff([]CheckResult{tt.want}, tally("c", "d", rows, tt.current, apHealth)); diff != "" {
				t.Errorf("tally() (-want +got):\n%s", diff)
			}
		})
	}
}

func FuzzParseCSV(f *testing.F) {
	f.Add("id,version,alias\n1,1,AP\n")
	f.Add("\ufeffID,版本,备注\n2,3,'-x\n")
	f.Add("id\n")
	f.Fuzz(func(t *testing.T, content string) {
		rows, err := parseCSV(content)
		if err == nil && (len(rows) == 0 || len(rows) > maxImportRows) {
			t.Fatalf("parseCSV() = %d rows without error", len(rows))
		}
	})
}

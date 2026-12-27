package wireless

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/budget"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/wireless/quality"
	"github.com/gatework/wireless/vendors/h3c"

	"github.com/google/go-cmp/cmp"
)

// h3cOutputs answers the H3C collection commands from testdata.
func h3cOutputs(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{"screen-length disable": "", "display version": "H3C Comware Software, Version 7.1.070, Release TEST", "display device manuinfo": "Slot 1 CPU 0:\n DEVICE_SERIAL_NUMBER : WLC-SERIAL-0001\n"}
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

func (fakeSession) Prompt() string { return "<WLC>" }
func (fakeSession) Close() error   { return nil }

func (s fakeSession) Collect(_ context.Context, commands []string, _ *budget.Budget) (capture.Capture, error) {
	out := capture.Capture{Prompt: s.Prompt()}
	for _, cmd := range commands {
		body, ok := s.outputs[cmd]
		result := capture.Output{Command: cmd, Raw: body, Prompt: out.Prompt, RecordedAt: time.Now()}
		if !ok {
			result.Failure = failure.CodeRejected
		}
		out.Outputs = append(out.Outputs, result)
	}
	return out, nil
}

func snapshotOf(t *testing.T, outputs map[string]string, dims []string) observed {
	t.Helper()
	vendor := h3c.New(h3c.Options{})
	raw, err := (fakeSession{outputs: outputs}).Collect(t.Context(), vendor.CollectCommands(wirelessDimensions(dims)...), nil)
	if err != nil {
		t.Fatal(err)
	}
	return decodeCapture(t.Context(), vendor, raw, dims, time.Now())
}

func TestDecode_H3C(t *testing.T) {
	t.Parallel()
	dims := []string{DimAccessPoints, DimRadios, DimBSSes, DimClients}
	out := h3cOutputs(t)
	out[h3c.CommandClients] = strings.Replace(out[h3c.CommandClients], "SSID : Office", "SSID : Office\nRSSI : 40", 1)
	o := snapshotOf(t, out, dims)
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
	type radio struct{ AP, Band, State string }
	var radios []radio
	for _, r := range o.radios(1) {
		radios = append(radios, radio{r.APName, r.Band, r.Status})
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
	if len(clients) != 2 || clients[0].MAC != "02:00:00:00:01:01" || clients[0].IP != "198.51.100.10" || clients[0].SSID != "Office" || clients[1].APName != "AP-GONE" {
		t.Errorf("clients = %+v", clients)
	}
	if len(clients) != 2 || clients[0].LinkQuality == nil || clients[0].LinkQuality.Grade != quality.GradeExcellent.String() || clients[1].LinkQuality == nil || clients[1].LinkQuality.Grade != quality.GradeUnknown.String() {
		t.Fatalf("client quality = %+v", clients)
	}

}

func TestDecode_Outcomes(t *testing.T) {
	t.Parallel()
	all := h3cOutputs(t)
	noClients := h3cOutputs(t)
	delete(noClients, "display wlan client verbose")
	shortClients := h3cOutputs(t)
	shortClients[h3c.CommandClients] = strings.Replace(shortClients[h3c.CommandClients], "Total number of clients: 2", "Total number of clients: 3", 1)
	shortBSS := h3cOutputs(t)
	shortBSS[h3c.CommandBSS], _, _ = strings.Cut(shortBSS[h3c.CommandBSS], "AP name : AP-HALL")
	tests := []struct {
		name    string
		outputs map[string]string
		dims    []string
		want    CollectionStatus
		results map[string]string
	}{
		{"every dimension complete", all, []string{DimAccessPoints, DimClients}, CollectionSucceeded,
			map[string]string{DimAccessPoints: "complete", DimClients: "complete"}},
		{"a rejected command is partial", noClients, []string{DimAccessPoints, DimClients}, CollectionPartial,
			map[string]string{DimAccessPoints: "complete", DimClients: "failed"}},
		{"client count mismatch does not confirm replacement", shortClients, []string{DimClients}, CollectionPartial,
			map[string]string{DimClients: "partial"}},
		{"truncated BSS does not confirm replacement", shortBSS, []string{DimBSSes}, CollectionPartial,
			map[string]string{DimBSSes: "partial"}},
		{"nothing answered", map[string]string{}, []string{DimClients}, CollectionFailed,
			map[string]string{DimClients: "failed"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			o := snapshotOf(t, tt.outputs, tt.dims)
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

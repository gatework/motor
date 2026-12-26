package assurance

import (
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/gatework/go-zabbix"
)

func TestDegradedEvidencePrecedesGaps(t *testing.T) {
	t.Parallel()
	now := time.Unix(1600000000, 0)
	b := Binding{Port: "Eth1/1", Items: map[string]string{"status": "2", "in": "1"}}
	stale := zabbix.Item{ItemID: "1", LastValue: "0", LastClock: "1", State: "0", Status: "0"}
	down := zabbix.Item{ItemID: "2", LastValue: "2", LastClock: strconv.FormatInt(now.Unix(), 10), State: "0", Status: "0"}
	obs := zabbix.Observation{Host: zabbix.Host{Status: "0", MaintenanceStatus: "0"}, Items: []zabbix.Item{stale, down}}
	for range 2 {
		e := evaluate(b, obs, now, time.Time{}, time.Time{}, time.Minute)
		if e.Result != Degraded || e.Reason != "interface_down" {
			t.Fatalf("down hidden by gap: %+v", e)
		}
		slices.Reverse(obs.Items)
	}
	obs.Partial = true
	obs.Problems = []zabbix.Problem{{Severity: "5", EventID: "2"}}
	if e := evaluate(b, obs, now, time.Time{}, time.Time{}, time.Minute); e.Result != Degraded || e.Reason != "severe_alert" {
		t.Fatalf("high severity hidden: %+v", e)
	}
}

func TestEvidenceExpiresWhileWaiting(t *testing.T) {
	t.Parallel()
	now := time.Now()
	oldest := now.Add(-59 * time.Second)
	r := Report{Result: Pass, Evidence: []Evidence{{Result: Pass, ObservedAt: &now}, {Result: Pass, ObservedAt: &oldest}}}
	s := New(nil, nil, nil, Config{MaxAge: time.Minute})
	if !s.Fresh(r, now) || s.Fresh(r, now.Add(2*time.Second)) {
		t.Fatal("oldest sample did not expire")
	}
	for _, raw := range []string{"0x1p2", "1_2", "1e-9999", "NaN", "Inf", "-1", ""} {
		if _, ok := sampleValue(raw); ok {
			t.Fatalf("invalid sample %q accepted", raw)
		}
	}
}

func TestCorrelateConflictingEndpoint(t *testing.T) {
	t.Parallel()
	paths := []Location{
		{DeviceID: 1, Path: "local", Port: "Eth1/1", Source: "fabric", Coverage: "complete"},
		{DeviceID: 1, Path: "local", Port: "Ethernet1/10", Source: "netdisco", Coverage: "complete"},
		{DeviceID: 2, Path: "remote", Source: "fabric", Coverage: "complete"},
	}
	markContradictions(paths)
	if !paths[0].Conflict || !paths[1].Conflict || paths[2].Conflict {
		t.Fatalf("incorrect correlation: %+v", paths)
	}
}

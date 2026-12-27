package assurance

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gatework/go-zabbix"
	"github.com/gatework/motor/internal/netops/device"
)

type monitorScenario struct {
	mode  string
	since time.Time
	reads atomic.Int32
}

func TestCheckZabbix(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		mode, result, reason string
		attempts             int
	}{
		{"poll", Pass, "", 2},
		{"stale_before", Unknown, "sample_unavailable", 1},
		{"open", Degraded, "severe_alert", 1},
		{"recovered", Degraded, "severe_alert", 1},
		{"down", Degraded, "interface_down", 1},
		{"timeout", Unknown, "unavailable", 1},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			t.Parallel()
			// The change and the next read may belong to the same second.
			since := time.Now().Add(-3 * time.Second).Truncate(time.Second).Add(345 * time.Nanosecond)
			if tc.mode == "stale_before" {
				since = time.Time{}
			}
			test := &monitorScenario{mode: tc.mode, since: since}
			client := test.client(t)
			cfg := Config{Interval: time.Millisecond, Timeout: 2 * time.Second, MaxAge: time.Minute}
			if tc.mode == "timeout" {
				cfg.Timeout = 250 * time.Millisecond
			}
			service := New(nil, nil, client, cfg)
			b := Binding{Port: "Ethernet1/1", HostID: "1", State: "manual", Items: map[string]string{"in": "11", "out": "12", "status": "13"}}
			start := time.Now()
			r := service.Check(t.Context(), device.Device{IP: "192.0.2.1"}, Scope{Bindings: []Binding{b}}, Domain{}, since)
			if time.Since(start) > cfg.Timeout+time.Second || r.Attempts != tc.attempts || r.Result != tc.result ||
				len(r.Evidence) != 1 || r.Evidence[0].Reason != tc.reason {
				t.Fatalf("unexpected evaluation: %+v", r)
			}
			e := r.Evidence[0]
			if tc.mode == "poll" && (test.reads.Load() != 2 || e.Samples["11"] != "0" || e.ObservedAt == nil || !e.ObservedAt.Equal(since.Add(time.Nanosecond))) {
				t.Fatalf("fresh zero or sample time lost: %+v", e)
			}
			if tc.reason == "severe_alert" && (len(e.Alerts) != 1 || e.Alerts[0] != "61") {
				t.Fatalf("missing alert: %+v", e)
			}
		})
	}
}

func (s *monitorScenario) client(t *testing.T) *zabbix.Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var rpc struct {
			ID     int64
			Method string
			Params struct {
				ObjectIDs, HostIDs []string
				Filter             map[string]any
				TimeFrom           int64 `json:"time_from"`
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&rpc); err != nil {
			t.Error(err)
			return
		}
		var result any
		switch rpc.Method {
		case "hostinterface.get":
			if len(rpc.Params.HostIDs) != 1 || rpc.Params.HostIDs[0] != "1" || rpc.Params.Filter["type"] != float64(2) {
				t.Error("manual endpoint lookup lost host scope")
			}
			result = []zabbix.HostInterface{{HostID: "1", InterfaceID: "81", Type: "2", UseIP: "1", IP: "192.0.2.1"}}
		case "host.get":
			result = []zabbix.Host{{HostID: "1", Status: "0", MaintenanceStatus: "0"}}
		case "item.get":
			if s.mode == "timeout" {
				select {
				case <-r.Context().Done():
				case <-time.After(3 * time.Second):
					t.Error("upstream request was not canceled")
				}
				return
			}
			result = s.items()
		case "trigger.get":
			result = []zabbix.Trigger{{TriggerID: "51", Status: "0", State: "0", Value: "0", Priority: "4", Items: []zabbix.Item{{HostID: "1", ItemID: "13"}}}}
		case "problem.get", "event.get":
			if len(rpc.Params.ObjectIDs) != 1 || rpc.Params.ObjectIDs[0] != "51" {
				t.Error("alert search lost trigger scope")
			}
			result = s.alerts(t, rpc.Method, rpc.Params.TimeFrom)
		default:
			t.Errorf("unexpected API operation: %s", rpc.Method)
		}
		if err := json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": rpc.ID, "result": result}); err != nil && r.Context().Err() == nil {
			t.Error(err)
		}
	}))
	t.Cleanup(server.Close)
	client, err := zabbix.New(server.URL+"/api_jsonrpc.php", zabbix.Version80, zabbix.WithAPIToken("fixture"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func (s *monitorScenario) items() []zabbix.Item {
	at := s.since.Add(time.Nanosecond)
	if s.mode == "stale_before" {
		at = time.Now().Add(-10 * time.Minute)
	}
	if s.reads.Add(1) == 1 && s.mode == "poll" {
		at = s.since
	}
	rows := portItems()
	for i := range rows {
		rows[i].LastClock = strconv.FormatInt(at.Unix(), 10)
		rows[i].LastNS = strconv.Itoa(at.Nanosecond())
		rows[i].State, rows[i].LastValue = "0", "0"
	}
	rows[2].LastValue = "1"
	if s.mode == "down" {
		rows[2].LastValue = "2"
	}
	return rows
}

func (s *monitorScenario) alerts(t *testing.T, method string, from int64) any {
	t.Helper()
	if method == "problem.get" {
		if from != 0 {
			t.Error("open problems incorrectly filtered by start time")
		}
		if s.mode == "open" {
			return []zabbix.Problem{{EventID: "61", ObjectID: "51", Source: "0", Object: "0", Clock: "1", NS: "0", Severity: "5", REventID: "0"}}
		}
		return []zabbix.Problem{}
	}
	if s.mode == "recovered" {
		if from != s.since.Unix() {
			t.Error("events outside change window")
		}
		return []zabbix.Event{{EventID: "61", ObjectID: "51", Source: "0", Object: "0", Clock: strconv.FormatInt(from, 10), NS: "346", Severity: "4", Value: "1", REventID: "62"}}
	}
	return []zabbix.Event{}
}

func TestReviewIncludesFailuresBeforeReadback(t *testing.T) {
	t.Parallel()
	started := time.Now().Add(-5 * time.Second).Truncate(time.Second)
	test := &monitorScenario{mode: "recovered", since: started}
	s := New(nil, nil, test.client(t), Config{Interval: time.Millisecond, Timeout: time.Second})
	b := Binding{Port: "Ethernet1/1", HostID: "1", State: "manual", Items: map[string]string{"in": "11", "out": "12", "status": "13"}}
	r := s.Review(t.Context(), device.Device{IP: "192.0.2.1"}, Scope{Bindings: []Binding{b}}, Domain{}, started, started.Add(time.Second))
	if r.Result != Degraded || r.Attempts != 1 || len(r.Evidence) != 1 || r.Evidence[0].Reason != "severe_alert" {
		t.Fatalf("lost recovered event during write: %+v", r)
	}
}

package fabric_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gatework/go-netdisco"
	"github.com/gatework/go-zabbix"
	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/assurance"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/netops/fabric"
)

func queueBatch(t *testing.T, f fixture) int64 {
	t.Helper()
	ctx := t.Context()
	names := []string{"SZX9-LEF02", "SZX9-LEF03"}
	f.net.configs[f.leaf[names[1]].IP] = fabric.LeafConfig(names[1], "", true)
	f.collect(t, "12345678-1234-4234-8234-123456789012")
	ch, err := f.svc.CreateChange(ctx, 1, f.fabric.ID, fabric.ChangeInput{ChangeSpec: f.gatewaySpec(names...), RequestKey: "12345678-1234-4234-8234-123456789013"})
	if err != nil {
		t.Fatal(err)
	}
	if ch.ReviewDigest == "" || ch.Targets[0].AssuranceScope.Target.Generation != 1 {
		t.Fatal("no identity in review")
	}
	ch2, err := f.svc.ApproveChange(ctx, 2, ch.ID, fabric.Review{Version: ch.Version, WindowStart: time.Now().Add(-time.Hour), WindowEnd: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.ExecuteChange(ctx, 1, ch.ID, ch2.Version); err != nil {
		t.Fatal(err)
	}
	return ch.ID
}

func runBatch(t *testing.T, f fixture, id int64) fabric.ChangeDetail {
	t.Helper()
	if err := f.runner.RunChange(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if err := f.runner.RunChange(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	got, err := f.svc.Change(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestBatchChecksEveryTargetBeforeWriting(t *testing.T) {
	t.Parallel()
	for _, tc := range []string{"inventory", "configuration", "source", "binding", "permission", "scope", "transport", "missing_guard", "owner", "returned"} {
		t.Run(tc, func(t *testing.T) {
			t.Parallel()
			f := setupOwned(t, true)
			id := queueBatch(t, f)
			last := f.leaf["SZX9-LEF03"]
			var err error
			switch tc {
			case "owner", "returned":
				transfer := fabric.MemberInput{Version: 2, Source: fabric.SourceManual, FabricID: &f.fabric.ID, ExecutionOwner: "cli"}
				var assigned fabric.MemberView
				assigned, err = f.svc.SetMember(t.Context(), 1, last.ID, transfer)
				if tc == "returned" && err == nil {
					transfer.Version, transfer.ExecutionOwner = assigned.Version, "motor"
					_, err = f.svc.SetMember(t.Context(), 1, last.ID, transfer)
				}
			case "inventory":
				err = f.db.Model(&device.Device{}).Where("id = ?", last.ID).Update("identity_generation", 2).Error
			case "configuration":
				f.net.configs[last.IP] += "interface loopback123\n"
			case "source":
				ip := f.leaf["SZX9-LEF01"].IP
				f.net.configs[ip] = strings.Replace(f.net.configs[ip], gateway, "10.10.0.2/24", 1)
			case "binding":
				err = f.db.Create(&assurance.Binding{DeviceID: last.ID, Generation: 1, State: "pending", Port: "Vlan10", Items: map[string]string{}, Version: 1}).Error
			case "missing_guard":
				f.svc.SetAssurance(assurance.New(f.db, nil, nil, assurance.Config{}), nil)
			case "permission":
				f.svc.SetAssurance(assurance.New(f.db, nil, nil, assurance.Config{}), func(context.Context, int64, string) (bool, error) { return false, nil })
			case "scope":
				err = f.db.Exec("UPDATE fabric_change_targets SET assurance_scope = '{}' WHERE change_id = ? AND position = 2", id).Error
			case "transport":
				err = f.db.Create(&access.ConnectionSetting{DeviceID: last.ID, Protocol: "ssh", Port: 2222, Version: 1}).Error
			}
			if err != nil {
				t.Fatal(err)
			}
			got := runBatch(t, f, id)
			if got.Status != fabric.ChangeFailed || got.Targets[0].Attempted || got.Targets[1].Attempted {
				t.Fatalf("unsafe batch result: %s, %s, %s", got.Status, got.Targets[0].ErrorCode, got.Targets[1].ErrorCode)
			}
		})
	}
}

func TestBusinessFailureStopsVerifiedBatch(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"down", "timeout", "runtime", "unrelated", "healthy"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			f := setupOwned(t, true)
			first := f.leaf["SZX9-LEF02"]
			var written atomic.Int32
			port := "Vlan10"
			if mode == "unrelated" {
				port = "Eth1/7"
			}
			b := assurance.Binding{DeviceID: first.ID, Generation: 1, State: "manual", Port: port, HostID: "10", Items: map[string]string{"status": "21"}, Version: 1}
			if err := f.db.Create(&b).Error; err != nil {
				t.Fatal(err)
			}
			if mode != "unrelated" {
				client := reviewMonitor(t, first.IP, &written, mode)
				f.svc.SetAssurance(assurance.New(f.db, nil, client, assurance.Config{Timeout: 450 * time.Millisecond, Interval: 25 * time.Millisecond}), func(context.Context, int64, string) (bool, error) { return true, nil })
			}
			id := queueBatch(t, f)
			for _, name := range []string{"SZX9-LEF02", "SZX9-LEF03"} {
				ip := f.leaf[name].IP
				f.net.writes[ip] = func(_ string) string {
					written.Add(1)
					if mode == "runtime" {
						f.net.shows[ip] = map[string]string{"show nve peers": strings.Replace(healthyRuntime["show nve peers"], " Up ", " Down ", 1)}
					}
					return fabric.LeafConfig(name, gateway, true)
				}
			}
			got := runBatch(t, f, id)
			checkBatchResult(t, f, got, mode, written.Load())
		})
	}
}

func checkBatchResult(t *testing.T, f fixture, got fabric.ChangeDetail, mode string, writes int32) {
	t.Helper()
	tg := got.Targets[0]
	if !tg.Verified || !tg.Attempted {
		t.Fatalf("expected confirmed configuration, got %s, %s", tg.Status, tg.ErrorCode)
	}
	if mode == "unrelated" || mode == "healthy" {
		if got.Status != fabric.ChangeSucceeded || writes != 2 {
			t.Fatalf("required scope: %s, %s, %s", got.Status, tg.BusinessResult, tg.ErrorCode)
		}
		return
	}
	if got.Status != fabric.ChangeFailed || tg.Status != fabric.ChangeTargetFailed || got.Targets[1].Attempted || got.Targets[1].Status != fabric.ChangeTargetCancelled || writes != 1 {
		t.Fatalf("batch should stop, got %s, writes %d", got.Status, writes)
	}
	want := map[string]string{"runtime": "not_checked", "timeout": "unknown", "down": "degraded"}
	if tg.BusinessResult != want[mode] || (mode == "runtime") != (tg.RuntimeResult == assurance.Degraded) {
		t.Fatalf("wrong outcomes: %s / %s", tg.RuntimeResult, tg.BusinessResult)
	}
	if err := f.leases.Acquire(t.Context(), tg.DeviceID, "review", time.Minute); err != nil {
		t.Fatal(err)
	}
	retry := fabric.ChangeInput{ChangeSpec: f.gatewaySpec("SZX9-LEF03"), RequestKey: "81caefa4-4840-4f96-a058-61ffe677d1a3"}
	if _, err := f.svc.CreateChange(t.Context(), 1, f.fabric.ID, retry); err == nil {
		t.Fatal("new draft bypassed manual review")
	}
	if _, err := f.svc.RecordReview(t.Context(), 2, got.ID, "重新采集并重新规划余下目标"); err != nil {
		t.Fatal(err)
	}
	if next, err := f.svc.CreateChange(t.Context(), 1, f.fabric.ID, retry); err != nil || next.ApprovedBy != nil || next.Status != fabric.ChangeDraft {
		t.Fatalf("fresh draft unavailable after review: %v", err)
	}
	rows, err := f.svc.Checks(t.Context(), got.ID)
	if err != nil || len(rows) < 6 || rows[len(rows)-1].Phase != "review" {
		t.Fatalf("missing audit history: %v %v", rows, err)
	}
	if err := f.svc.ExecuteChange(t.Context(), 1, got.ID, got.Version); err == nil {
		t.Fatal("review resumed a terminal batch")
	}
}

func reviewMonitor(t *testing.T, ip string, writes *atomic.Int32, mode string) *zabbix.Client {
	t.Helper()
	start := time.Now().Add(-time.Minute)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var rpc struct {
			ID     int64
			Method string
		}
		if err := json.NewDecoder(r.Body).Decode(&rpc); err != nil {
			t.Error(err)
			return
		}
		var result any
		switch rpc.Method {
		case "hostinterface.get":
			result = []zabbix.HostInterface{{HostID: "10", InterfaceID: "81", IP: ip, Type: "2", UseIP: "1"}}
		case "host.get":
			result = []zabbix.Host{{HostID: "10", Status: "0", MaintenanceStatus: "0"}}
		case "item.get":
			at, value := time.Now(), "1"
			if mode == "timeout" {
				at = start
			}
			if mode == "down" && writes.Load() > 0 {
				value = "2"
			}
			port := "Vlan10"
			if mode == "endpoint" {
				port = "Ethernet1/1"
			}
			result = []zabbix.Item{{HostID: "10", ItemID: "21", Key: "net.if.status[ifOperStatus.7]", Name: "Interface " + port + ": operational status", ValueType: "3", Status: "0", State: "0", LastValue: value, LastClock: strconv.FormatInt(at.Unix(), 10), LastNS: strconv.Itoa(at.Nanosecond())}}
		case "trigger.get":
			result = []zabbix.Trigger{}
		default:
			t.Errorf("unexpected rpc %s", rpc.Method)
		}
		if err := json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": rpc.ID, "result": result}); err != nil && r.Context().Err() == nil {
			t.Error(err)
		}
	}))
	t.Cleanup(server.Close)
	c, err := zabbix.New(server.URL+"/api_jsonrpc.php", zabbix.Version74, zabbix.WithAPIToken("fixture"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.CloseIdleConnections)
	return c
}

func TestWorkerLostAfterConfigurationCheckpoint(t *testing.T) {
	t.Parallel()
	f := setupOwned(t, true)
	id := queueBatch(t, f)
	now := time.Now().Add(-time.Hour)
	if err := f.db.Exec("UPDATE fabric_changes SET status='running',started_at=? WHERE id=?", now, id).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Exec("UPDATE fabric_change_targets SET status='running',started_at=?,attempted=true,verified=true,runtime_result='pass',business_result='unknown' WHERE change_id=? AND position=1", now, id).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.runner.RunRecover(t.Context()); err != nil {
		t.Fatal(err)
	}
	got := runBatch(t, f, id)
	first := got.Targets[0]
	if got.Status != fabric.ChangeFailed || !first.Verified || first.RuntimeResult != "pass" || first.BusinessResult != "unknown" || got.Targets[1].Attempted || got.Targets[1].Status != fabric.ChangeTargetCancelled {
		t.Fatalf("lost verified checkpoint: %s, %s, %s", got.Status, first.Status, first.ErrorCode)
	}
}

func TestJointEndpointReview(t *testing.T) {
	t.Parallel()
	for _, moved := range []bool{false, true} {
		t.Run("moved="+strconv.FormatBool(moved), func(t *testing.T) {
			t.Parallel()
			f := setupOwned(t, true)
			first := f.leaf["SZX9-LEF02"]
			f.net.configs[first.IP] += "interface Ethernet1/1\n  switchport\n  switchport mode access\n  switchport access vlan 10\n"
			var writes atomic.Int32
			for _, name := range []string{first.Name, "SZX9-LEF03"} {
				f.net.writes[f.leaf[name].IP] = func(cfg string) string {
					writes.Add(1)
					return strings.Replace(cfg, "  vrf member tenant\n", "  vrf member tenant\n  ip address "+gateway+"\n", 1)
				}
			}
			source := reviewDiscovery(t, first.IP, &writes, moved)
			monitor := reviewMonitor(t, first.IP, &writes, "endpoint")
			s := assurance.New(f.db, source, monitor, assurance.Config{Timeout: time.Second, Interval: 50 * time.Millisecond})
			f.svc.SetAssurance(s, allowOperator)
			_, err := s.Bind(t.Context(), 2, 0, assurance.BindingInput{DeviceID: first.ID, Generation: 1, Port: "Ethernet1/1", NetdiscoPort: "Eth1/1",
				Endpoint: "02:00:00:00:00:01", HostID: "10", Items: map[string]string{"status": "21"}})
			if err != nil {
				t.Fatal(err)
			}
			got := runBatch(t, f, queueBatch(t, f))
			firstResult := got.Targets[0]
			if !firstResult.Verified || firstResult.RuntimeResult != "pass" {
				t.Fatalf("unexpected config failure: %s", firstResult.ErrorCode)
			}
			if moved {
				if firstResult.BusinessResult != "unknown" || writes.Load() != 1 || got.Targets[1].Attempted {
					t.Fatalf("missing endpoint accepted: %s, writes=%d", firstResult.BusinessResult, writes.Load())
				}
			} else if firstResult.BusinessResult != "pass" || got.Status != fabric.ChangeSucceeded || writes.Load() != 2 {
				t.Fatalf("fresh endpoint rejected: %s, writes=%d", firstResult.BusinessResult, writes.Load())
			}
		})
	}
}

func reviewDiscovery(t *testing.T, ip string, writes *atomic.Int32, moved bool) *device.Netdisco {
	t.Helper()
	base := "/api/v1/object/device/" + ip
	const port = "Eth1/1"
	path := base + "/port/" + port
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Error("Netdisco mutation during review")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		stamp := time.Now().Add(-20 * time.Millisecond).UTC().Format(time.RFC3339Nano)
		var body any
		switch r.URL.Path {
		case base:
			body = netdisco.Device{IP: ip, LastDiscover: &stamp, LastMACSuck: &stamp}
		case path:
			body = netdisco.DevicePort{IP: ip, Port: port, Up: new("up"), UpAdmin: new("up")}
		case path + "/properties":
			body = netdisco.DevicePortProperties{IP: ip, Port: port}
		case path + "/port_vlans":
			body = []netdisco.DevicePortVLAN{{IP: ip, Port: port, VLAN: 10, Native: true, LastDiscover: &stamp}}
		case path + "/agg_master", path + "/neighbor":
			w.WriteHeader(http.StatusNotFound)
			return
		case base + "/nodes":
			nodes := []netdisco.Node{}
			if !moved || writes.Load() == 0 {
				nodes = append(nodes, netdisco.Node{Switch: ip, Port: port, VLAN: "10", IPs: []netdisco.NodeIP{}, MAC: "02:00:00:00:00:01", Active: new(true), TimeLast: &stamp})
			}
			body = nodes
		default:
			t.Errorf("unexpected Netdisco request: %s", r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if err := json.NewEncoder(w).Encode(body); err != nil && r.Context().Err() == nil {
			t.Error(err)
		}
	}))
	t.Cleanup(srv.Close)
	source, err := device.NewNetdisco(device.NetdiscoConfig{URL: srv.URL, APIKey: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	return source
}

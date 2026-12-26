package assurance

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gatework/go-zabbix"
)

func portItems() []zabbix.Item {
	rows := []zabbix.Item{
		{ItemID: "11", Key: "net.if.in[ifHCInOctets.101]", Units: "bps"},
		{ItemID: "12", Key: "net.if.out[ifHCOutOctets.101]", Units: "Bps"},
		{ItemID: "13", Key: "net.if.status[ifOperStatus.101]"},
	}
	for i := range rows {
		r := &rows[i]
		r.HostID, r.Status, r.ValueType, r.Flags = "1", "0", "3", "4"
		r.Name = "Interface Ethernet1/1(peer): status"
		r.DiscoveryData.Present, r.DiscoveryRule.Present = true, true
		r.DiscoveryData.Value = &zabbix.DiscoveryData{Status: "0", ParentItemID: "31"}
		r.DiscoveryRule.Value = &zabbix.DiscoveryRule{ItemID: "21", HostID: "1", TemplateID: "22", Status: "0", State: "0"}
		r.Tags = []zabbix.Tag{{Tag: "interface", Value: "Eth1/1"}}
	}
	return rows
}

func TestChooseBinding(t *testing.T) {
	t.Parallel()
	rows := portItems()
	b, rule := chooseBinding("1", "Ethernet1/1", rows)
	if b.State != "automatic" || b.HostID != "1" || b.Port != "Ethernet1/1" || !maps.Equal(b.Items, map[string]string{"in": "11", "out": "12", "status": "13"}) || rule != "22" {
		t.Fatalf("binding = %+v, rule = %v", b, rule)
	}
	for _, tc := range []struct {
		name, port string
		rows       []zabbix.Item
		state      string
	}{
		{"duplicate", "Ethernet1/1", append(rows, rows[2]), "ambiguous"},
		{"truncated", "Ethernet1/1", make([]zabbix.Item, candidateLimit+1), "ambiguous"},
		{"partial", "Ethernet1/1", rows[:2], ""},
		{"substring", "Ethernet1/10", rows, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, id := chooseBinding("1", tc.port, tc.rows)
			if got.State != tc.state || len(got.Items) != 0 || id != "" {
				t.Errorf("unsafe candidate selection %+v, rule = %s", got, id)
			}
		})
	}
}

func TestValidateItems(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		mutate func(*zabbix.Item)
	}{
		{"host", func(r *zabbix.Item) { r.HostID = "2" }},
		{"unsupported discovery", func(r *zabbix.Item) { r.DiscoveryRule.Value.State = "1" }},
		{"owner", func(r *zabbix.Item) { r.DiscoveryRule.Value.HostID = "2" }},
		{"other rule", func(r *zabbix.Item) { r.DiscoveryRule.Value.ItemID = "23" }},
		{"lost", func(r *zabbix.Item) { r.DiscoveryData.Value.Status = "1" }},
		{"rediscovered", func(r *zabbix.Item) { r.Key = "net.if.in[ifInOctets.102]" }},
		{"wrong role", func(r *zabbix.Item) { r.Key = "net.if.out[ifOutOctets.101]" }},
		{"counter", func(r *zabbix.Item) { r.Units = "bytes" }},
		{"name conflicts", func(r *zabbix.Item) { r.Name = "Interface Ethernet1/10: input" }},
		{"tag conflicts", func(r *zabbix.Item) { r.Tags[0].Value = "Eth1/10" }},
		{"duplicate", func(r *zabbix.Item) { r.ItemID = "13" }},
		{"disabled", func(r *zabbix.Item) { r.Status = "1" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rows := portItems()
			obs := zabbix.Observation{Host: zabbix.Host{HostID: "1"}, Items: []zabbix.Item{rows[2], rows[0]}}
			roles := map[string]string{"in": "11", "status": "13"}
			if err := validateItems("1", "Eth1/1", roles, obs); err != nil {
				t.Fatal(err)
			}
			tc.mutate(&obs.Items[1])
			if err := validateItems("1", "Eth1/1", roles, obs); !errors.Is(err, errBinding) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestMatchDiscoveryTemplate(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, template, state string
		rules                 []string
		duplicate             bool
	}{
		{"nexus", "Cisco Nexus by SNMP", "automatic", nil, false},
		{"untrusted", "Other", "", nil, false},
		{"override", "Other", "automatic", []string{"Other"}, false},
		{"override excludes defaults", "IF-MIB", "", []string{"Other"}, false},
		{"same address", "IF-MIB", "ambiguous", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := matchClient(t, tc.template, tc.duplicate)
			b, err := match(t.Context(), c, "192.0.2.1", "Eth1/1", tc.rules)
			if err != nil || b.State != tc.state || b.State == "automatic" && b.Template != tc.template {
				t.Fatalf("binding=%+v, error=%v", b, err)
			}
			if err := validateHost(t.Context(), c, "192.0.2.1", "1"); err != nil {
				t.Fatal(err)
			}
			if err := validateHost(t.Context(), c, "192.0.2.2", "1"); !errors.Is(err, errBinding) {
				t.Fatalf("wrong IP: %v", err)
			}
		})
	}
}

func matchClient(t *testing.T, template string, duplicate bool, extra ...zabbix.HostInterface) *zabbix.Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var rpc struct {
			ID     int64
			Method string
			Params struct {
				ItemIDs, TemplateIDs, HostIDs []string
				Filter                        map[string]any
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&rpc); err != nil {
			t.Error(err)
			return
		}
		var result any
		switch rpc.Method {
		case "hostinterface.get":
			if rpc.Params.Filter["type"] != float64(2) {
				t.Error("missing SNMP scope")
			}
			rows := []zabbix.HostInterface{{HostID: "1", InterfaceID: "81", IP: "192.0.2.1", Type: "2", UseIP: "1"}}
			if _, byIP := rpc.Params.Filter["ip"]; byIP {
				if rpc.Params.Filter["useip"] != float64(1) {
					t.Error("management IP selection missing")
				}
			} else {
				if len(rpc.Params.Filter) != 1 || len(rpc.Params.HostIDs) != 1 || rpc.Params.HostIDs[0] != "1" {
					t.Error("expected all SNMP endpoints on selected host")
				}
				rows = append(rows, extra...)
			}
			if duplicate && len(rpc.Params.HostIDs) == 0 {
				rows = append(rows, zabbix.HostInterface{HostID: "2", IP: "192.0.2.1", Type: "2", UseIP: "1"})
			}
			result = rows
		case "item.get":
			if len(rpc.Params.HostIDs) != 1 || rpc.Params.HostIDs[0] != "1" {
				t.Error("unexpected host")
			}
			result = portItems()
		case "discoveryrule.get":
			if len(rpc.Params.ItemIDs) != 1 || rpc.Params.ItemIDs[0] != "22" {
				t.Error("unexpected parent")
			}
			result = []zabbix.DiscoveryRule{{HostID: "41", ItemID: "22"}}
		case "template.get":
			if len(rpc.Params.TemplateIDs) != 1 || rpc.Params.TemplateIDs[0] != "41" {
				t.Error("unexpected template")
			}
			result = []zabbix.Template{{TemplateID: "41", Host: template}}
		default:
			t.Errorf("unexpected %v", rpc.Method)
		}
		if err := json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": rpc.ID, "result": result}); err != nil {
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

func TestSiteTagAndRevalidation(t *testing.T) {
	t.Parallel()
	rows := portItems()
	for i := range rows {
		rows[i].Name = "Local description"
		rows[i].Tags[0].Tag = "port-nom"
	}
	if b, _ := chooseBinding("1", "Ethernet1/1", rows); b.State != "" {
		t.Fatal("untrusted label matched")
	}
	rules := []string{"tag=PORT-NOM"}
	b, _ := chooseBinding("1", "Ethernet1/1", rows, rules...)
	b.Template = "IF-MIB"
	obs := zabbix.Observation{Host: zabbix.Host{HostID: "1"}, Items: rows}
	c := matchClient(t, b.Template, false)
	if b.State != "automatic" || validateBinding(t.Context(), c, b, obs, rules) != nil {
		t.Fatalf("site tag failed, binding=%+v", b)
	}
	b.Template = "Cisco Nexus by SNMP"
	if !errors.Is(validateBinding(t.Context(), c, b, obs, rules), errBinding) {
		t.Fatal("reassigned template accepted")
	}
}

func TestSharedHostRejected(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		extra zabbix.HostInterface
	}{
		{"other device", zabbix.HostInterface{HostID: "1", InterfaceID: "82", Type: "2", UseIP: "1", IP: "192.0.2.2"}},
		{"DNS endpoint", zabbix.HostInterface{HostID: "1", InterfaceID: "82", Type: "2", UseIP: "0", IP: "192.0.2.1", DNS: "other.example"}},
		{"duplicate address", zabbix.HostInterface{HostID: "1", InterfaceID: "82", Type: "2", UseIP: "1", IP: "192.0.2.1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			client := matchClient(t, "IF-MIB", false, tc.extra)
			got, err := match(t.Context(), client, "192.0.2.1", "Eth1/1", nil)
			if err != nil || got.State != "ambiguous" || len(got.Items) > 0 {
				t.Fatalf("unsafe automatic match %+v, error %v", got, err)
			}
			if err = validateHost(t.Context(), client, "192.0.2.1", "1"); !errors.Is(err, errBinding) {
				t.Fatalf("unsafe manual match: %v", err)
			}
		})
	}
}

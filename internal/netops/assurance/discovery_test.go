package assurance

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/gatework/go-netdisco"
	"github.com/gatework/motor/internal/netops/device"
)

const (
	switchIP    = "192.0.2.12"
	switchPort  = "Eth1/2"
	endpointIP  = "198.51.100.7"
	endpointMAC = "02:00:00:00:00:07"
)

func TestDiscover(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 25, 15, 0, 0, 0, time.UTC)
	since := now.Add(-time.Minute)
	stamp := func(offset time.Duration) *string { return new(now.Add(offset).Format(time.RFC3339Nano)) }
	for _, tc := range []struct {
		name, target, want, reason string
		change                     func(*netdisco.PortObservation)
	}{
		{"read port", "", Pass, "", nil},
		{"IP", endpointIP, Pass, "", nil},
		{"MAC", "0200.0000.0007", Pass, "", nil},
		{"wrong candidate", "198.51.100.8", Unknown, "endpoint_unconfirmed", nil},
		{"interface down", "", Degraded, "interface_down", func(o *netdisco.PortObservation) { o.Port.Up = new("down") }},
		{"admin unknown", "", Unknown, "port_status_unknown", func(o *netdisco.PortObservation) { o.Port.UpAdmin = nil }},
		{"blocked", "", Degraded, "stp_blocked", func(o *netdisco.PortObservation) { o.Port.STP = new("blocking") }},
		{"error disabled", "", Degraded, "error_disabled", func(o *netdisco.PortObservation) { o.Properties.ErrorDisableCause = new("bpduguard") }},
		{"serial changed", "", Unknown, "identity_mismatch", func(o *netdisco.PortObservation) { o.Device.Serial = new("other") }},
		{"port changed", "", Unknown, "identity_mismatch", func(o *netdisco.PortObservation) { o.Port.Port = "Eth2/1" }},
		{"device changed", "", Unknown, "identity_mismatch", func(o *netdisco.PortObservation) { o.Device.IP = "192.0.2.122" }},
		{"expired", "", Unknown, "discovery_stale", func(o *netdisco.PortObservation) { o.Device.LastDiscover = stamp(-6 * time.Minute) }},
		{"future", "", Unknown, "discovery_stale", func(o *netdisco.PortObservation) { o.Device.LastDiscover = stamp(time.Second) }},
		{"equal readback", "", Unknown, "discovery_stale", func(o *netdisco.PortObservation) { o.Device.LastDiscover = stamp(-time.Minute) }},
		{"VLAN stale", "", Unknown, "vlan_unconfirmed", func(o *netdisco.PortObservation) { o.VLANs[0].LastDiscover = stamp(-2 * time.Minute) }},
		{"VLAN absent", "", Unknown, "vlan_unconfirmed", func(o *netdisco.PortObservation) { o.VLANs[0].VLAN = 101 }},
		{"node VLAN", endpointIP, Unknown, "endpoint_unconfirmed", func(o *netdisco.PortObservation) { o.Nodes[0].VLAN = "101" }},
		{"node missing", endpointIP, Unknown, "endpoint_unconfirmed", func(o *netdisco.PortObservation) { o.Nodes = nil }},
		{"node activity unknown", endpointMAC, Unknown, "endpoint_unconfirmed", func(o *netdisco.PortObservation) { o.Nodes[0].Active = nil }},
		{"node stale", endpointMAC, Unknown, "endpoint_unconfirmed", func(o *netdisco.PortObservation) { o.Nodes[0].TimeLast = stamp(-2 * time.Minute) }},
		{"MAC learning stale", endpointMAC, Unknown, "endpoint_unconfirmed", func(o *netdisco.PortObservation) { o.Device.LastMACSuck = stamp(-2 * time.Minute) }},
		{"IP history", endpointIP, Unknown, "endpoint_unconfirmed", func(o *netdisco.PortObservation) { o.Nodes[0].IPs[0].Active = new(false) }},
		{"IP stale", endpointIP, Unknown, "endpoint_unconfirmed", func(o *netdisco.PortObservation) { o.Nodes[0].IPs[0].TimeLast = stamp(-2 * time.Minute) }},
		{"IP VRF unknown", endpointIP, Unknown, "endpoint_unconfirmed", func(o *netdisco.PortObservation) { o.Nodes[0].IPs[0].VRF = nil }},
		{"IP VRF ambiguous", endpointIP, Unknown, "endpoint_unconfirmed", func(o *netdisco.PortObservation) {
			ip := o.Nodes[0].IPs[0]
			ip.VRF = new("blue")
			o.Nodes[0].IPs = append(o.Nodes[0].IPs, ip)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			o := netdisco.PortObservation{
				Device:     netdisco.Device{IP: switchIP, Serial: new("A"), LastDiscover: stamp(-10 * time.Second), LastMACSuck: stamp(-12 * time.Second)},
				Port:       netdisco.DevicePort{IP: switchIP, Port: switchPort, Up: new("up"), UpAdmin: new("up")},
				Properties: &netdisco.DevicePortProperties{IP: switchIP, Port: switchPort},
				VLANs:      []netdisco.DevicePortVLAN{{IP: switchIP, Port: switchPort, VLAN: 100, EgressTag: true, LastDiscover: stamp(-20 * time.Second)}},
				Nodes:      []netdisco.Node{{Switch: switchIP, Port: switchPort, MAC: endpointMAC, VLAN: "0100", Active: new(true), TimeLast: stamp(-24 * time.Second), IPs: []netdisco.NodeIP{{IP: endpointIP, MAC: endpointMAC, Active: new(true), VRF: new(""), TimeLast: stamp(-30 * time.Second)}}}},
			}
			if tc.change != nil {
				tc.change(&o)
			}
			source := discoveryFixture(t, o)
			d := device.Device{ID: 42, IP: switchIP, Serial: "A", IdentityGeneration: 2}
			b := Binding{Port: "Ethernet1/2", NetdiscoPort: switchPort, Endpoint: tc.target, DeviceID: d.ID, Generation: 2}
			e := discover(t.Context(), source, d, b, Domain{VLAN: 100}, now, since, 5*time.Minute)
			if e.Source != "netdisco" || e.Port != b.Port || e.Result != tc.want || e.Reason != tc.reason {
				t.Fatalf("evidence = %+v", e)
			}
			if e.Result == Pass && !slices.Equal(e.Endpoints, []string{endpointMAC, endpointIP}) {
				t.Fatalf("endpoints = %v", e.Endpoints)
			}
			if tc.name == "IP" && (e.ObservedAt == nil || !e.ObservedAt.Equal(now.Add(-30*time.Second))) {
				t.Fatalf("observed at %v", e.ObservedAt)
			}
		})
	}
}

func TestDiscoveryRequiresReviewedVRF(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 25, 15, 0, 0, 0, time.UTC)
	stamp := now.Add(-time.Second).Format(time.RFC3339Nano)
	for _, tc := range []struct {
		name string
		vrfs []*string
		want string
	}{
		{"wrong tenant", []*string{new("red")}, Unknown},
		{"unknown tenant", []*string{nil}, Unknown},
		{"same address in distinct tenants", []*string{new("red"), new("blue")}, Pass},
		{"case mismatch", []*string{new("Blue")}, Unknown},
		{"exact tenant", []*string{new("blue")}, Pass},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			n := netdisco.Node{Switch: switchIP, Port: switchPort, VLAN: "100", MAC: endpointMAC, Active: new(true), TimeLast: &stamp}
			for _, vrf := range tc.vrfs {
				n.IPs = append(n.IPs, netdisco.NodeIP{IP: endpointIP, MAC: endpointMAC, Active: new(true), VRF: vrf, TimeLast: &stamp})
			}
			obs := netdisco.PortObservation{
				Device:     netdisco.Device{IP: switchIP, LastDiscover: &stamp, LastMACSuck: &stamp},
				Port:       netdisco.DevicePort{IP: switchIP, Port: switchPort, Up: new("up"), UpAdmin: new("up")},
				Properties: &netdisco.DevicePortProperties{IP: switchIP, Port: switchPort},
				Nodes:      []netdisco.Node{n},
				VLANs:      []netdisco.DevicePortVLAN{{IP: switchIP, Port: switchPort, VLAN: 100, EgressTag: true, LastDiscover: &stamp}},
			}
			source := discoveryFixture(t, obs)
			d := device.Device{ID: 42, IdentityGeneration: 2, IP: switchIP}
			b := Binding{DeviceID: 42, Generation: 2, Port: "Ethernet1/2", NetdiscoPort: switchPort, Endpoint: endpointIP}
			got := discover(t.Context(), source, d, b, Domain{VLAN: 100, VRF: "blue"}, now, now.Add(-time.Minute), time.Minute)
			if got.Result != tc.want {
				t.Fatalf("VRF evidence=%+v, want %s", got, tc.want)
			}
		})
	}
}

func discoveryFixture(t *testing.T, o netdisco.PortObservation) *device.Netdisco {
	t.Helper()
	const base = "/t/lab/api/v1/object/device/" + switchIP
	const port = base + "/port/" + switchPort
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Error("unexpected mutation")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var body any
		switch r.URL.Path {
		case base:
			body = o.Device
		case port:
			body = o.Port
		case port + "/properties":
			body = o.Properties
		case port + "/agg_master", port + "/neighbor":
			w.WriteHeader(http.StatusNotFound)
			return
		case port + "/port_vlans":
			body = o.VLANs
		case base + "/nodes":
			body = append([]netdisco.Node{}, o.Nodes...)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if err := json.NewEncoder(w).Encode(body); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(server.Close)
	source, err := device.NewNetdisco(device.NetdiscoConfig{URL: server.URL, Tenant: "lab", APIKey: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	return source
}

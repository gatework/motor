package fabric_test

import (
	"slices"
	"testing"

	"github.com/gatework/motor/internal/netops/assurance"
	"github.com/gatework/motor/internal/netops/fabric"
)

const bundleConfig = `interface port-channel10
  switchport
  switchport mode trunk
  switchport trunk allowed vlan 10
  no shutdown
interface Ethernet1/1
  channel-group 10 mode active
interface Ethernet1/2
  channel-group 10 mode active
interface Ethernet1/3
  switchport
  switchport mode access
  switchport access vlan 11
`

func collectRuntime(t *testing.T, f fixture) {
	t.Helper()
	c, err := f.svc.RequestCollection(t.Context(), 1, f.fabric.ID, fabric.CollectionInput{
		RequestKey: "de49c905-d842-4e60-9be1-40b4da46432a", Mode: fabric.ModeAll,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.runner.RunCollection(t.Context(), c.ID); err != nil {
		t.Fatal(err)
	}
}

func TestLocateConfiguredCarriers(t *testing.T) {
	t.Parallel()
	f := setup(t, false)
	d := f.leaf["SZX9-LEF01"]
	ctx := t.Context()
	f.net.configs[d.IP] += bundleConfig
	byPort := assurance.Query{DeviceID: d.ID, Port: "Eth1/2"}
	rows, err := f.svc.Locate(ctx, byPort)
	if err != nil || len(rows) != 1 || rows[0].Coverage != "missing" || rows[0].VLAN != 0 {
		t.Fatalf("invented evidence before collection: %+v/%v", rows, err)
	}
	f.collect(t, "6b6f7467-4c32-490b-bea2-d75bdc1a4448")
	rows, err = f.svc.Locate(ctx, byPort)
	if err != nil || len(rows) != 1 {
		t.Fatalf("port paths %+v/%v", rows, err)
	}
	l := rows[0]
	if l.Port != "Ethernet1/2" || l.Bundle != "port-channel10" || !slices.Equal(l.Members, []string{"Ethernet1/1", "Ethernet1/2"}) ||
		l.FabricID != f.fabric.ID || l.VLAN != 10 || l.VNI != 10010 || l.VRF != "tenant" || l.Coverage != "complete" ||
		l.IdentityGeneration == 0 || l.MemberGeneration == 0 || l.CollectionID == 0 || l.ObservedAt == nil {
		t.Fatalf("member did not inherit bundle policy: %+v", l)
	}
	rows, err = f.svc.Locate(ctx, assurance.Query{FabricID: f.fabric.ID, VNI: 10010})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range rows {
		if r.DeviceID == d.ID {
			names = append(names, r.Port)
		}
	}
	if !slices.Equal(names, []string{"Ethernet1/1", "Ethernet1/2", "Vlan10", "port-channel10"}) {
		t.Fatalf("affected ports %v", names)
	}
	f.net.shows[d.IP] = map[string]string{"show nve vni": "Interface VNI Multicast-group State Mode Type [BD/VRF] Flags\nnve1 10011 UnicastBGP Up CP L2 [10] SA\n"}
	collectRuntime(t, f)
	rows, err = f.svc.Locate(ctx, byPort)
	if err != nil || len(rows) != 1 || !rows[0].Conflict || rows[0].VNI != 0 || rows[0].Coverage == "complete" {
		t.Fatalf("conflicting runtime hidden: %+v/%v", rows, err)
	}
	rows, err = f.svc.Locate(ctx, assurance.Query{FabricID: f.fabric.ID, VNI: 10011})
	if err != nil || len(rows) == 0 || !rows[0].Conflict || rows[0].VNI != 0 || len(rows[0].Observations) != 2 {
		t.Fatalf("one-sided VNI conflict: %+v/%v", rows, err)
	}
}

func TestLocateForwardingPaths(t *testing.T) {
	t.Parallel()
	f := setup(t, false)
	ctx := t.Context()
	for _, d := range f.leaf {
		f.net.shows[d.IP] = map[string]string{
			"show mac address-table":       "VLAN MAC Address Type age Secure NTFY Ports\n",
			"show l2route evpn mac all":    "Topology MAC Address Prod Flags Seq No Next-Hops\n",
			"show l2route evpn mac-ip all": "Topology MAC Address Host IP Prod Flags Seq No Next-Hops\n",
		}
	}
	f.net.configs["10.9.0.1"] += bundleConfig
	f.net.shows["10.9.0.1"]["show mac address-table"] += "* 10 5254.00aa.0001 dynamic 0 F F Po10\n"
	f.net.shows["10.9.0.2"]["show mac address-table"] += "+ 10 5254.00aa.0001 dynamic NA F F Eth1/1\n"
	f.net.shows["10.9.0.3"]["show l2route evpn mac-ip all"] += "10 5254.00aa.0001 10.10.0.21 BGP -- 0 10.0.1.2,10.0.1.3\n"
	collectRuntime(t, f)
	q := assurance.Query{Endpoint: "52:54:00:aa:00:01", FabricID: f.fabric.ID, VNI: 10010}
	rows, err := f.svc.Locate(ctx, q)
	if err != nil || len(rows) != 4 {
		t.Fatalf("paths %+v/%v", rows, err)
	}
	if rows[0].Path != "local" || rows[0].Coverage != "complete" || rows[0].Port != "port-channel10" ||
		len(rows[0].Members) != 2 || rows[1].Path != "peer" || rows[1].Port != "" {
		t.Fatalf("local or vPC path %+v", rows)
	}
	for _, r := range rows[2:] {
		if r.Path != "remote" || r.Port != "" || r.VRF != "tenant" || r.VLAN != 10 || r.NextHop == "" {
			t.Fatalf("incorrect remote path %+v", r)
		}
	}
	if rows[2].NextHop == rows[3].NextHop {
		t.Fatal("lost ECMP path")
	}
	out, err := f.svc.Endpoints(ctx, fabric.EndpointFilter{Keyword: "10.10.0.0/24", VLAN: 10, VRF: "tenant", VNI: 10010})
	if err != nil || out.Count != 2 {
		t.Fatalf("scoped CIDR: %+v/%v", out, err)
	}
	out, err = f.svc.Endpoints(ctx, fabric.EndpointFilter{Keyword: q.Endpoint, VRF: "foreign"})
	if err != nil || out.Count != 0 {
		t.Fatalf("foreign VRF matched: %+v/%v", out, err)
	}
}

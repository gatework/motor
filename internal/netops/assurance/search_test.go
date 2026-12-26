package assurance

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gatework/go-netdisco"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/database/dbtest"
)

func TestSightings(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := dbtest.New(t)
	if err := db.WithContext(ctx).Exec("INSERT INTO devices(id,ip,name,identity_generation) VALUES(41,?, 'sw1',3)", switchIP).Error; err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().UTC().Truncate(time.Second).Add(-time.Minute).Format(time.RFC3339)
	binding := netdisco.NodeIP{IP: endpointIP, MAC: endpointMAC, VRF: new(""), Active: new(true), TimeLast: &stamp}
	path := netdisco.Node{MAC: endpointMAC, Port: switchPort, Switch: switchIP, VLAN: "0010", Active: new(true), TimeLast: &stamp}
	stale := path
	stale.TimeLast = new("2000-01-01T00:00:00Z")
	other := path
	other.Switch = "192.0.2.99"
	trunk := path
	trunk.NeighborIsDevice = new(true)
	history := path
	history.Active = new(false)
	wrong := path
	wrong.MAC = "02:00:00:00:00:09"
	inactive := binding
	inactive.Active = new(false)
	unknown := binding
	unknown.VRF = nil
	vrf := binding
	vrf.VRF = new("green")
	unrelated := binding
	unrelated.IP = "198.51.100.9"
	for _, tc := range []struct {
		name, query string
		bindings    []netdisco.NodeIP
		paths       []netdisco.Node
		want        string
	}{
		{"exact IP", endpointIP, []netdisco.NodeIP{inactive, unrelated, binding}, []netdisco.Node{wrong, history, path}, "complete"},
		{"MAC", "0200.0000.0007", nil, []netdisco.Node{path}, "complete"},
		{"old binding", endpointIP, []netdisco.NodeIP{inactive}, nil, ""},
		{"wrong IP", endpointIP, []netdisco.NodeIP{unrelated}, nil, ""},
		{"unknown VRF", endpointIP, []netdisco.NodeIP{unknown}, []netdisco.Node{path}, "partial"},
		{"two VRFs", endpointIP, []netdisco.NodeIP{binding, vrf}, []netdisco.Node{path}, "partial"},
		{"multiple paths", endpointMAC, nil, []netdisco.Node{other, path}, "partial"},
		{"uplink", endpointMAC, nil, []netdisco.Node{trunk}, "partial"},
		{"stale", endpointMAC, nil, []netdisco.Node{stale}, "partial"},
		{"unmanaged", endpointMAC, nil, []netdisco.Node{other}, ""},
		{"wrong MAC", endpointMAC, nil, []netdisco.Node{wrong}, ""},
		{"old sighting", endpointMAC, nil, []netdisco.Node{history}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := New(db, searchFixture(t, tc.bindings, tc.paths), nil, Config{})
			got, err := s.sightings(t.Context(), tc.query)
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("unexpected result: %+v", got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("got %+v", got)
			}
			p := got[0]
			if p.Source != "netdisco" || p.Path != "local" || p.Coverage != tc.want || p.DeviceID != 41 || p.IdentityGeneration != 3 || p.MAC != endpointMAC || p.Port != switchPort || p.VLAN != 10 {
				t.Fatalf("path=%+v", p)
			}
			if tc.query == endpointIP && p.IP != tc.query {
				t.Fatalf("missing IP: %+v", p)
			}
		})
	}
	s := New(db, searchFixture(t, nil, []netdisco.Node{path}), nil, Config{})
	if _, err := s.sightings(ctx, "192.0.2.0/24"); !errors.Is(err, apperr.ErrInvalid) {
		t.Fatalf("prefix accepted: %v", err)
	}
}

func TestSightingsConflict(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := dbtest.New(t)
	if err := db.WithContext(ctx).Exec("INSERT INTO devices(id,ip,name,identity_conflict,pending_serial) VALUES(41,?, 'sw1', true, 'new')", switchIP).Error; err != nil {
		t.Fatal(err)
	}
	path := netdisco.Node{MAC: endpointMAC, Port: switchPort, Switch: switchIP, VLAN: "0010", Active: new(true), TimeLast: new(time.Now().UTC().Format(time.RFC3339))}
	s := New(db, searchFixture(t, nil, []netdisco.Node{path}), nil, Config{})
	got, err := s.sightings(ctx, endpointMAC)
	if err != nil || len(got) != 1 || got[0].Coverage != "partial" || !got[0].Conflict {
		t.Fatalf("conflict: %+v, %v", got, err)
	}
}

func searchFixture(t *testing.T, addresses []netdisco.NodeIP, paths []netdisco.Node) *device.Netdisco {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Method != http.MethodGet || r.URL.Path != "/t/lab/api/v1/search/node" || q.Get("partial") != "false" || q.Get("archived") != "false" || q.Get("show_vendor") != "false" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var body any
		switch q.Get("q") {
		case endpointIP:
			body = map[string]any{"macs": addresses}
		case endpointMAC:
			body = map[string]any{"sightings": paths}
		default:
			t.Errorf("unexpected search for %s", q.Get("q"))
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

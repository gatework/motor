package circuit_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/gatework/go-zabbix"

	"github.com/gatework/motor/internal/netops/circuit"
	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/database/dbtest"
)

func input(no string) circuit.Input {
	return circuit.Input{
		CircuitNo: no, Name: "总部-机房", Provider: "电信", Category: "mpls", Purpose: "backup",
		Status: circuit.StatusPlanned, Payer: "us", Currency: "CNY",
	}
}

func TestService_Lifecycle(t *testing.T) {
	t.Parallel()
	db := dbtest.New(t)
	ctx := t.Context()
	s := circuit.NewService(db, nil)

	c, err := s.Create(ctx, 1, input(" ct-001 "))
	if err != nil {
		t.Fatal(err)
	}
	if c.CircuitNo != "CT-001" || c.Version != 1 {
		t.Fatalf("Create() = %+v", c)
	}
	if _, err := s.Create(ctx, 1, input("CT-001")); !errors.Is(err, circuit.ErrNumberTaken) {
		t.Fatalf("duplicate Create() = %v", err)
	}
	missing := int64(999)
	bad := input("CT-002")
	bad.A.DeviceID = &missing
	if _, err := s.Create(ctx, 1, bad); !errors.Is(err, circuit.ErrDeviceNotFound) {
		t.Fatalf("Create(unknown device) = %v", err)
	}
	bound := input("CT-003")
	bound.A.ZabbixHostID, bound.A.ZabbixInItem = "10084", "23456"
	if _, err := s.Create(ctx, 1, bound); !errors.Is(err, circuit.ErrZabbixOff) {
		t.Fatalf("Create(binding without zabbix) = %v", err)
	}

	installed, err := circuit.ParseDate("2026-10-02")
	if err != nil {
		t.Fatal(err)
	}
	expires, err := circuit.ParseDate("2026-10-01")
	if err != nil {
		t.Fatal(err)
	}
	dates := input("CT-004")
	dates.InstalledOn, dates.ExpiresOn = &installed, &expires
	if _, err := s.Create(ctx, 1, dates); !errors.Is(err, circuit.ErrContractDates) {
		t.Fatalf("Create(expiry before installation) = %v", err)
	}
	dates.Version = c.Version
	if _, err := s.Update(ctx, 1, c.ID, dates); !errors.Is(err, circuit.ErrContractDates) {
		t.Fatalf("Update(expiry before installation) = %v", err)
	}
	dates.ExpiresOn = dates.InstalledOn
	if _, err := s.Create(ctx, 1, dates); err != nil {
		t.Fatalf("same-day circuit: %v", err)
	}

	in := input("CT-001")
	in.Status, in.Version = circuit.StatusTerminated, c.Version
	in.Notes = "decommissioned"
	updated, err := s.Update(ctx, 1, c.ID, in)
	if err != nil || updated.Version != 2 || updated.Notes != "decommissioned" {
		t.Fatalf("Update() = %+v, %v", updated, err)
	}
	if _, err := s.Update(ctx, 1, c.ID, in); !errors.Is(err, circuit.ErrConflict) {
		t.Fatalf("stale Update() = %v, want ErrConflict", err)
	}
	in.Status, in.Version = circuit.StatusActive, updated.Version
	if _, err := s.Update(ctx, 1, c.ID, in); !errors.Is(err, circuit.ErrTerminated) {
		t.Fatalf("reviving a terminated circuit = %v", err)
	}
	if err := s.Delete(ctx, c.ID, updated.Version); !errors.Is(err, circuit.ErrNotPlanned) {
		t.Fatalf("Delete(terminated) = %v", err)
	}
	if _, err := s.Traffic(ctx, c.ID, "2h"); !errors.Is(err, circuit.ErrPeriod) {
		t.Fatalf("Traffic(2h) = %v", err)
	}
	tr, err := s.Traffic(ctx, c.ID, "24h")
	if err != nil || tr.Configured || len(tr.Series) != 0 {
		t.Fatalf("Traffic() without zabbix = %+v, %v", tr, err)
	}
}

type trafficMetrics struct {
	bindings func([]zabbix.RateBinding)
	queries  func([]zabbix.TrafficQuery)
}

func (trafficMetrics) Hosts(context.Context, string) (zabbix.MonitoredHostList, error) {
	return zabbix.MonitoredHostList{}, errors.New("unexpected host search")
}

func (trafficMetrics) Items(context.Context, zabbix.HostID, string) (zabbix.MonitoredItemList, error) {
	return zabbix.MonitoredItemList{}, errors.New("unexpected item search")
}

func (m trafficMetrics) ResolveRateBindings(_ context.Context, pairs []zabbix.RateBinding) ([]zabbix.RateBindingResult, error) {
	if m.bindings != nil {
		m.bindings(pairs)
	}
	var out []zabbix.RateBindingResult
	for _, p := range pairs {
		out = append(out, zabbix.RateBindingResult{
			Host: zabbix.MonitoredHost{ID: p.HostID},
			Item: zabbix.MonitoredItem{ID: p.ItemID, HostID: p.HostID, Status: "0", ValueType: "3", Units: "bps"},
		})
	}
	return out, nil
}

func (m trafficMetrics) TrafficBatch(_ context.Context, queries []zabbix.TrafficQuery) ([]zabbix.TrafficResult, error) {
	if m.queries != nil {
		m.queries(queries)
	}
	out := make([]zabbix.TrafficResult, len(queries))
	for i, q := range queries {
		out[i].Series, out[i].Err = sample(q)
	}
	return out, nil
}

func sample(q zabbix.TrafficQuery) (zabbix.TrafficSeries, error) {
	switch q.ItemID {
	case "11":
		zero := float64(0)
		return zabbix.TrafficSeries{Partial: true, SampleCount: 1, LastSampleAt: &q.Till, CurrentBPS: &zero, PeakBPS: &zero,
			Points: []zabbix.TrafficPoint{{Clock: q.Till, BPS: &zero}}}, nil
	case "12":
		return zabbix.TrafficSeries{}, errors.New("item unavailable")
	case "13":
		return zabbix.TrafficSeries{Stale: true, LastSampleAt: &q.From, Points: []zabbix.TrafficPoint{{Clock: q.From}}}, nil
	default:
		return zabbix.TrafficSeries{}, errors.New("unexpected traffic query")
	}
}

func TestTrafficKeepsIndependentSeriesEvidence(t *testing.T) {
	t.Parallel()
	batches := 0
	s := circuit.NewService(dbtest.New(t), trafficMetrics{queries: func(queries []zabbix.TrafficQuery) {
		batches++
		if len(queries) != 3 || queries[0].ItemID != "11" || queries[1].ItemID != "12" || queries[2].ItemID != "13" {
			t.Fatal("directions or unbound item changed")
		}
		for _, q := range queries {
			if q.From != queries[0].From || q.Till != queries[0].Till || q.UseTrends {
				t.Fatal("inconsistent windows")
			}
		}
	}})
	in := input("CT-100")
	in.A.ZabbixHostID, in.A.ZabbixInItem, in.A.ZabbixOutItem = "1", "11", "12"
	in.Z.ZabbixHostID, in.Z.ZabbixInItem = "1", "13"
	c, err := s.Create(t.Context(), 1, in)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := s.Traffic(t.Context(), c.ID, "1h")
	if err != nil || len(tr.Series) != 4 || batches != 1 {
		t.Fatalf("Traffic = %+v, %v", tr, err)
	}
	got := tr.Series
	if got[0].State != circuit.StateOK || !got[0].Partial || got[0].Stale || got[0].CurrentBPS == nil || *got[0].CurrentBPS != 0 ||
		got[1].State != circuit.StateUnavailable || got[2].State != circuit.StateEmpty || !got[2].Stale ||
		got[3].State != circuit.StateUnbound || got[3].ItemID != "" {
		t.Fatalf("traffic evidence = %+v", got)
	}
}

func TestBindingIdentityAndValidation(t *testing.T) {
	t.Parallel()
	s := circuit.NewService(nil, trafficMetrics{})
	for _, id := range []circuit.HostID{"", "0", "01", "-1", "3.2", "9e8", "abc", "123456789012345678901234567890123"} {
		if _, err := s.ZabbixItems(t.Context(), id, ""); !errors.Is(err, apperr.ErrInvalid) {
			t.Errorf("host %q: %v", id, err)
		}
	}
	for _, id := range []circuit.ItemID{"0", "01", "1.2", "9e8", "-1", "123456789012345678901234567890123"} {
		in := input("invalid")
		in.A.ZabbixHostID, in.A.ZabbixInItem = "1", id
		if _, err := s.Create(t.Context(), 1, in); !errors.Is(err, circuit.ErrBinding) {
			t.Errorf("invalid item %q: %v", id, err)
		}
	}
	in := input("duplicate")
	in.A.ZabbixHostID, in.A.ZabbixInItem, in.A.ZabbixOutItem = "1", "10", "10"
	if _, err := s.Create(t.Context(), 1, in); !errors.Is(err, circuit.ErrBinding) {
		t.Fatalf("duplicate directions: %v", err)
	}
	in.A.ZabbixOutItem, in.Z.ZabbixHostID, in.Z.ZabbixOutItem = "", "2", "10"
	if _, err := s.Create(t.Context(), 1, in); !errors.Is(err, circuit.ErrBinding) {
		t.Fatalf("duplicate endpoints: %v", err)
	}
}

func TestBindingRefreshesOnlyChangedEndpoints(t *testing.T) {
	t.Parallel()
	const wide = "12345678901234567890123456789012"
	var calls [][]zabbix.RateBinding
	s := circuit.NewService(dbtest.New(t), trafficMetrics{bindings: func(pairs []zabbix.RateBinding) {
		calls = append(calls, pairs)
	}})
	ctx := t.Context()
	in := input("C-1")
	in.A.ZabbixHostID, in.A.ZabbixInItem, in.A.ZabbixOutItem = wide, "11", "12"
	in.Z.ZabbixHostID, in.Z.ZabbixOutItem = "2", "13"
	c, err := s.Create(ctx, 1, in)
	if err != nil || len(calls) != 1 || len(calls[0]) != 3 || calls[0][0].HostID != wide {
		t.Fatalf("create: %+v, %v", calls, err)
	}
	in.Notes, in.Version = "unrelated", c.Version
	c, err = s.Update(ctx, 1, c.ID, in)
	if err != nil || len(calls) != 1 {
		t.Fatalf("unrelated edit: %+v, %v", calls, err)
	}
	in.Z.Interface, in.Version = "Eth1/9", c.Version
	if _, err = s.Update(ctx, 1, c.ID, in); err != nil || len(calls) != 2 || len(calls[1]) != 1 || calls[1][0].ItemID != "13" {
		t.Fatalf("changed interface: %+v, %v", calls, err)
	}
	partial := input("C-2")
	partial.A.ZabbixHostID = "3"
	if _, err = s.Create(ctx, 1, partial); err != nil {
		t.Fatal(err)
	}
	for _, monitored := range []bool{true, false} {
		list, err := s.All(ctx, circuit.Filter{Monitored: &monitored})
		if err != nil || len(list) != 1 || (list[0].ID == c.ID) != monitored {
			t.Fatalf("monitored=%t returned %d, %v", monitored, len(list), err)
		}
	}
}

type choiceMetrics struct{ trafficMetrics }

func (choiceMetrics) Hosts(context.Context, string) (zabbix.MonitoredHostList, error) {
	return zabbix.MonitoredHostList{HasMore: true, Items: []zabbix.MonitoredHost{
		{ID: "18446744073709551619", Name: "edge", Host: "edge-1", Status: "0", MaintenanceStatus: "0"},
	}}, nil
}

func (choiceMetrics) Items(_ context.Context, id zabbix.HostID, _ string) (zabbix.MonitoredItemList, error) {
	return zabbix.MonitoredItemList{Items: []zabbix.MonitoredItem{
		{ID: "18446744073709551620", HostID: id, Name: "input", Key: "net.if.in", Units: "bps", LastValue: "hidden"},
	}}, nil
}

func TestBindingChoicesPreserveHTTPFields(t *testing.T) {
	t.Parallel()
	s := circuit.NewService(nil, choiceMetrics{})
	hosts, err := s.ZabbixHosts(t.Context(), "edge")
	if err != nil || len(hosts.Items) != 1 {
		t.Fatalf("hosts=%v, err=%v", hosts, err)
	}
	if data, err := json.Marshal(hosts); err != nil || string(data) != `{"items":[{"id":"18446744073709551619","name":"edge","host":"edge-1"}],"hasMore":true}` {
		t.Fatalf("host JSON = %s, err=%v", data, err)
	}
	items, err := s.ZabbixItems(t.Context(), hosts.Items[0].ID, "input")
	if err != nil {
		t.Fatal(err)
	}
	if data, err := json.Marshal(items); err != nil || string(data) != `{"items":[{"id":"18446744073709551620","hostId":"18446744073709551619","name":"input","key":"net.if.in","units":"bps"}],"hasMore":false}` {
		t.Fatalf("item JSON = %s, err=%v", data, err)
	}
}

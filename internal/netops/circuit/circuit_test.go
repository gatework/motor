package circuit_test

import (
	"context"
	"errors"
	"testing"

	"github.com/gatework/go-zabbix"

	"github.com/gatework/motor/internal/netops/circuit"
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

type trafficMetrics struct{}

func (trafficMetrics) Hosts(context.Context, string) (zabbix.MonitoredHostList, error) {
	return zabbix.MonitoredHostList{}, errors.New("unexpected host search")
}

func (trafficMetrics) Items(context.Context, string, string) (zabbix.MonitoredItemList, error) {
	return zabbix.MonitoredItemList{}, errors.New("unexpected item search")
}

func (trafficMetrics) Item(_ context.Context, id string) (zabbix.MonitoredItem, error) {
	return zabbix.MonitoredItem{ID: id, HostID: "1", Status: "0", ValueType: "3", Units: "bps"}, nil
}

func (trafficMetrics) Traffic(_ context.Context, q zabbix.TrafficQuery) (zabbix.TrafficSeries, error) {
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
	s := circuit.NewService(dbtest.New(t), trafficMetrics{})
	in := input("CT-100")
	in.A.ZabbixHostID, in.A.ZabbixInItem, in.A.ZabbixOutItem = "1", "11", "12"
	in.Z.ZabbixHostID, in.Z.ZabbixInItem = "1", "13"
	c, err := s.Create(t.Context(), 1, in)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := s.Traffic(t.Context(), c.ID, "1h")
	if err != nil || len(tr.Series) != 4 {
		t.Fatalf("Traffic = %+v, %v", tr, err)
	}
	got := tr.Series
	if got[0].State != circuit.StateOK || !got[0].Partial || got[0].Stale || got[0].CurrentBPS == nil || *got[0].CurrentBPS != 0 ||
		got[1].State != circuit.StateUnavailable || got[2].State != circuit.StateEmpty || !got[2].Stale ||
		got[3].State != circuit.StateUnbound || got[3].ItemID != "" {
		t.Fatalf("traffic evidence = %+v", got)
	}
}

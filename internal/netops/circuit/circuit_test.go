package circuit_test

import (
	"errors"
	"testing"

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

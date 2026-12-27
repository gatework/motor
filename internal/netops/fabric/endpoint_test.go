package fabric

import (
	"encoding/json"
	"testing"
	"time"

	fabricdevice "github.com/gatework/fabric/device"
	"github.com/gatework/fabric/observation"
)

func TestLocationKeepsIndependentObservations(t *testing.T) {
	t.Parallel()
	now := time.Unix(1700000000, 0).UTC()
	row := func(dim string, id int64, age time.Duration) Observation {
		return Observation{Dimension: dim, CollectionID: &id, AttemptCollectionID: &id, Status: "complete", AttemptStatus: "complete",
			Data: json.RawMessage(`{"format":1}`), ObservedAt: now.Add(-age), AttemptedAt: now.Add(-age)}
	}
	fdb := row(string(fabricdevice.DimMACs), 19, 2*time.Minute)
	fdb.AttemptStatus = "failed"
	fdb.AttemptCollectionID = new(int64(22))
	fdb.AttemptedAt = now
	rows := map[string]Observation{
		fdb.Dimension:                   fdb,
		string(fabricdevice.DimMACIPs):  row(string(fabricdevice.DimMACIPs), 21, time.Minute),
		string(fabricdevice.DimConfig):  row(string(fabricdevice.DimConfig), 20, 3*time.Minute),
		string(fabricdevice.DimNVEVNIs): row(string(fabricdevice.DimNVEVNIs), 18, 4*time.Minute),
	}
	loc := observation.Location{Source: fabricdevice.DimMACIPs, PortSource: fabricdevice.DimMACs, VLAN: 10, Port: "Ethernet1/1"}
	got := fromLocation(Endpoint{}, loc, rows, Fabric{RuntimeMinutes: 5, ConfigMinutes: 30}, now)
	if got.CollectionID != 21 || !got.ObservedAt.Equal(now.Add(-4*time.Minute)) || len(got.Observations) != 4 {
		t.Fatalf("mixed evidence collapsed: %+v", got)
	}
	if f := got.Observations[1]; f.CollectionID != 19 || f.Status != "partial" || f.AttemptCollectionID != 22 || f.AttemptStatus != "failed" {
		t.Fatalf("lost source after failed attempt: %+v", f)
	}
}

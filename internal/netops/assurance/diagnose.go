package assurance

import (
	"context"
	"time"

	"github.com/gatework/motor/internal/netops/circuit"
)

const locationLimit = 200

func (s *Service) diagnose(ctx context.Context, row Assessment) ([]Location, string) {
	paths, err := s.paths(ctx, row.Query)
	status := "complete"
	if err != nil || len(paths) == 0 || len(paths) > locationLimit {
		status = "partial"
	}
	if len(paths) > locationLimit {
		paths = paths[:locationLimit]
	}
	if row.Query.Endpoint != "" {
		markContradictions(paths)
	}
	edit, authErr := s.allowed(ctx, row.Actor, PermEdit)
	for i := range paths {
		if ctx.Err() != nil {
			return paths, "partial"
		}
		if !s.enrich(ctx, row, &paths[i], edit && authErr == nil) {
			status = "partial"
		}
	}
	return paths, status
}

func (s *Service) paths(ctx context.Context, q Query) ([]Location, error) {
	if q.CircuitID != 0 {
		var line circuit.Circuit
		if err := s.db.WithContext(ctx).Take(&line, q.CircuitID).Error; err != nil {
			return nil, err
		}
		var out []Location
		for _, e := range []circuit.Endpoint{line.A, line.Z} {
			if e.DeviceID == nil || e.Interface == "" {
				out = append(out, Location{Coverage: "missing"})
				continue
			}
			locs, err := s.paths(ctx, Query{DeviceID: *e.DeviceID, Port: canonical(e.Interface)})
			if err != nil {
				return out, err
			}
			out = append(out, locs...)
		}
		return out, nil
	}
	paths, err := s.locate(ctx, q)
	if len(paths) == 0 && q.DeviceID != 0 {
		paths = append(paths, Location{DeviceID: q.DeviceID, Port: q.Port, Coverage: "missing"})
	}
	if q.Endpoint != "" && q.FabricID == 0 && q.VNI == 0 && q.VLAN == 0 && q.VRF == "" && s.source != nil && s.source.Configured() {
		sightings, lookupErr := s.sightings(ctx, q.Endpoint)
		paths = append(paths, sightings...)
		if lookupErr != nil {
			return paths, lookupErr
		}
	}
	return paths, err
}

func (s *Service) enrich(ctx context.Context, row Assessment, l *Location, edit bool) bool {
	if l.Port == "" || l.DeviceID == 0 {
		return false
	}
	d, err := s.inventory(ctx, l.DeviceID)
	if err != nil || (l.IdentityGeneration != 0 && d.IdentityGeneration != l.IdentityGeneration) {
		l.Evidence = append(l.Evidence, Evidence{Source: "inventory", Result: Unknown, Reason: "identity_changed"})
		return false
	}
	l.IdentityGeneration = d.IdentityGeneration
	verified := l.Coverage == "complete" && !l.Conflict && len(l.Missing) == 0
	if l.Source == "netdisco" {
		probe := Binding{DeviceID: d.ID, Generation: d.IdentityGeneration, Port: l.Port, NetdiscoPort: l.Port, Endpoint: row.Query.Endpoint}
		obs := s.discovery(ctx, d, probe, Domain{VLAN: l.VLAN, VRF: l.VRF}, time.Time{})
		l.Evidence = append(l.Evidence, obs)
		if obs.Result != Pass {
			l.Coverage = "partial"
			verified = false
		}
	}
	b, err := s.resolveBinding(ctx, row.Actor, d, *l, edit)
	if err != nil || b.State == "ambiguous" || b.State == "pending" {
		verified = false
		l.Evidence = append(l.Evidence, Evidence{Source: "binding", Port: l.Port, Result: Unknown, Reason: "manual_review_required"})
	}
	if b.State != "" {
		l.Binding = &b
	}
	if b.Generation != 0 && b.Generation != d.IdentityGeneration {
		return false
	}
	if l.Source != "netdisco" {
		probe := b
		if probe.NetdiscoPort == "" {
			probe = Binding{DeviceID: d.ID, Generation: d.IdentityGeneration, Port: l.Port, NetdiscoPort: l.Port}
		}
		if row.Query.Endpoint != "" {
			probe.Endpoint = row.Query.Endpoint
		}
		l.Evidence = append(l.Evidence, s.discovery(ctx, d, probe, Domain{VLAN: l.VLAN, VRF: l.VRF}, time.Time{}))
	}
	if b.ready() && b.HostID != "" {
		l.Evidence = append(l.Evidence, s.monitor(ctx, d, b, time.Time{}))
	} else {
		l.Evidence = append(l.Evidence, Evidence{Source: "zabbix", Port: l.Port, Result: Unknown, Reason: "no_verified_binding"})
	}
	for _, e := range l.Evidence {
		if e.Result == Unknown {
			verified = false
		}
	}
	return verified
}

// A remote VTEP and a local switchport can describe the same endpoint.
// Disagreeing addresses or VLANs on the same attachment cannot. Keep both
// observations so an operator can inspect the evidence instead of picking a winner.
func markContradictions(paths []Location) {
	for i := range paths {
		a := &paths[i]
		if a.Port == "" || a.Path != "local" {
			continue
		}
		for j := i + 1; j < len(paths); j++ {
			b := &paths[j]
			if b.Path != "local" || b.Port == "" || a.DeviceID != b.DeviceID || a.Source == b.Source {
				continue
			}
			mismatch := canonical(a.Port) != canonical(b.Port) && canonical(a.Bundle) != canonical(b.Port) && canonical(b.Bundle) != canonical(a.Port)
			mismatch = mismatch || a.VLAN != 0 && b.VLAN != 0 && a.VLAN != b.VLAN
			mismatch = mismatch || a.MAC != "" && b.MAC != "" && endpointKey(a.MAC) != endpointKey(b.MAC)
			mismatch = mismatch || a.VRF != "" && b.VRF != "" && a.VRF != b.VRF
			if mismatch {
				a.Conflict, b.Conflict = true, true
				a.Coverage, b.Coverage = "partial", "partial"
			}
		}
	}
}

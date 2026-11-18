package firewall

import (
	"context"
	"fmt"
	"slices"

	fm "github.com/gatework/firemon"
	"github.com/gatework/firemon/flow"
	"github.com/gatework/firemon/snapshot"
)

// inventory is firemon's view of one domain: PostgreSQL decides which
// snapshot is current for each instance, the snapshot directory holds the
// immutable graphs.
type inventory struct {
	store    *snapshot.Store
	manifest snapshot.Manifest
	// per instance
	names  map[int64]string
	basis  map[int64]int64 // instance ID → snapshot ID
	scopes map[int64]scope
	zones  map[int64]map[string][]flow.AddressRange
}

// Manifest implements firemon's inventory.ManifestReader.
func (i *inventory) Manifest(context.Context) (snapshot.Manifest, error) {
	return i.manifest, nil
}

// Load implements firemon's inventory.RevisionLoader.
func (i *inventory) Load(ctx context.Context, revision string) (*fm.Firewall, error) {
	return i.store.Load(ctx, revision)
}

// inventory pins the current snapshot of every instance in a domain.
func (r *Runner) inventory(ctx context.Context, domainID int64) (*inventory, error) {
	var insts []Instance
	if err := r.svc.db.WithContext(ctx).Where("domain_id = ? AND current_snapshot_id IS NOT NULL", domainID).
		Order("id").Find(&insts).Error; err != nil {
		return nil, fmt.Errorf("firewall: domain instances: %w", err)
	}
	ids := make([]int64, 0, len(insts))
	for _, i := range insts {
		ids = append(ids, *i.CurrentSnapshotID)
	}
	var snaps []Snapshot
	if len(ids) > 0 {
		if err := r.svc.db.WithContext(ctx).Omit("diagnostics", "object_counts").Where("id IN ?", ids).Find(&snaps).Error; err != nil {
			return nil, fmt.Errorf("firewall: domain snapshots: %w", err)
		}
	}
	byID := make(map[int64]Snapshot, len(snaps))
	for _, s := range snaps {
		byID[s.ID] = s
	}
	inv := &inventory{
		store: r.store, names: map[int64]string{}, basis: map[int64]int64{}, scopes: map[int64]scope{},
		zones: map[int64]map[string][]flow.AddressRange{},
		manifest: snapshot.Manifest{
			Version: 1, Generation: 1, Devices: map[string]snapshot.Head{}, Reservations: map[string]snapshot.Reservation{},
			Publications: map[string]snapshot.Publication{}, Acknowledged: map[string]uint64{},
		},
	}
	for _, i := range insts {
		s, ok := byID[*i.CurrentSnapshotID]
		if !ok {
			continue
		}
		inv.names[i.ID], inv.basis[i.ID], inv.scopes[i.ID] = i.Name, s.ID, newScope(i, s)
		inv.zones[i.ID] = zoneRanges(s)
		inv.manifest.Devices[deviceKey(i.ID)] = snapshot.Head{
			Revision: s.Revision, SemanticDigest: s.SemanticDigest, SourceDigest: s.SourceDigest,
			Complete: s.Complete, LocationComplete: true, Generation: 1, Networks: parseRanges(s.Networks),
		}
	}
	return inv, nil
}

// currentBasis returns the instance → snapshot map a new analysis of the
// domain would use now.
func (s *Service) currentBasis(ctx context.Context, domainID int64) (map[int64]int64, error) {
	var insts []Instance
	if err := s.db.WithContext(ctx).Select("id, current_snapshot_id").
		Where("domain_id = ? AND current_snapshot_id IS NOT NULL", domainID).Find(&insts).Error; err != nil {
		return nil, fmt.Errorf("firewall: domain basis: %w", err)
	}
	out := make(map[int64]int64, len(insts))
	for _, i := range insts {
		out[i.ID] = *i.CurrentSnapshotID
	}
	return out, nil
}

func zoneRanges(s Snapshot) map[string][]flow.AddressRange {
	out := map[string][]flow.AddressRange{}
	for z, nets := range zoneNetworks(s) {
		out[z] = parseRanges(nets)
	}
	return out
}

// reversePath reports whether traffic from src plausibly arrives in zone
// from: no other zone holds a more specific network containing src. A
// source no zone contains is not ruled out.
func reversePath(zones map[string][]flow.AddressRange, from string, src flow.AddressRange) bool {
	var best *flow.AddressRange
	for _, rs := range zones {
		for i := range rs {
			if contains(rs[i], src) && (best == nil || contains(*best, rs[i])) {
				best = &rs[i]
			}
		}
	}
	if best == nil {
		return true
	}
	return slices.Contains(zones[from], *best)
}

func contains(outer, inner flow.AddressRange) bool {
	return outer.First.BitLen() == inner.First.BitLen() &&
		outer.First.Compare(inner.First) <= 0 && inner.Last.Compare(outer.Last) <= 0
}

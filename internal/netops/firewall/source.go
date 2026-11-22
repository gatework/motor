package firewall

import (
	"context"
	"fmt"

	fm "github.com/gatework/firemon"
	finv "github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/vendors/paloalto"
)

type inventory struct {
	native     *finv.Inventory
	names      map[int64]string
	revisions  map[int64]string
	basis      map[int64]int64
	versions   map[int64]int64
	scopes     map[int64]scope
	incomplete []int64
}

func (r *Runner) inventory(ctx context.Context, domainID int64) (*inventory, error) {
	var insts []Instance
	if err := r.svc.db.WithContext(ctx).Where("domain_id = ?", domainID).Order("id").Find(&insts).Error; err != nil {
		return nil, err
	}
	i := &inventory{names: map[int64]string{}, revisions: map[int64]string{}, basis: map[int64]int64{}, versions: map[int64]int64{}, scopes: map[int64]scope{}}
	var members []finv.Member
	opts := finv.Options{Now: r.svc.now}
	for _, inst := range insts {
		i.names[inst.ID] = inst.Name
		i.basis[inst.ID] = 0
		i.versions[inst.ID] = inst.Version
		if inst.CurrentSnapshotID == nil {
			i.incomplete = append(i.incomplete, inst.ID)
			continue
		}
		var snap Snapshot
		if err := r.svc.db.WithContext(ctx).Take(&snap, *inst.CurrentSnapshotID).Error; err != nil {
			return nil, err
		}
		i.basis[inst.ID] = snap.ID
		i.revisions[inst.ID] = snap.Revision
		if !snap.Complete {
			i.incomplete = append(i.incomplete, inst.ID)
			continue
		}
		fw, err := r.store.Load(ctx, snap.Revision)
		if err != nil {
			return nil, err
		}
		if fw.Fingerprint() != snap.SemanticDigest {
			return nil, fmt.Errorf("firewall: snapshot %d fingerprint mismatch", snap.ID)
		}
		sc := newScope(inst, snap)
		i.scopes[inst.ID] = sc
		key := deviceKey(inst.ID)
		member := finv.Member{Name: key, Cluster: inst.Cluster, Firewall: fw, Active: inst.ClusterRole == "active"}
		if fw.Vendor() == fm.VendorPaloAlto {
			member.Naming = paloalto.Naming()
		}
		members = append(members, member)
		if !sc.all && !sc.networks.IsEmpty() {
			opts.Protections = append(opts.Protections, finv.Protection{Firewall: key, Networks: sc.networks.Prefixes()})
		}
		bindings := storedBindings(inst)
		derived := zoneNetworks(snap)
		for zone := range sc.zones {
			if _, explicit := bindings[zone]; !explicit {
				bindings[zone] = derived[zone]
			}
		}
		for z, ns := range bindings {
			if _, known := derived[z]; !known {
				continue
			}
			set, err := addressSet(ns)
			if err != nil {
				return nil, err
			}
			opts.Zones = append(opts.Zones, finv.ZoneBinding{Firewall: key, Zone: z, Networks: set.Prefixes(), Protected: sc.zones[z]})
		}
	}
	var err error
	i.native, err = finv.New(members, opts)
	return i, err
}

type inventoryBasis struct {
	Snapshots map[int64]int64 `json:"snapshots"`
	Versions  map[int64]int64 `json:"versions"`
}

func (i *inventory) snapshotBasis() inventoryBasis {
	return inventoryBasis{Snapshots: i.basis, Versions: i.versions}
}

// currentBasis returns the snapshots and configuration versions of the domain.
func (s *Service) currentBasis(ctx context.Context, domainID int64) (inventoryBasis, error) {
	var insts []Instance
	if err := s.db.WithContext(ctx).Select("id, current_snapshot_id, version").
		Where("domain_id = ?", domainID).Find(&insts).Error; err != nil {
		return inventoryBasis{}, fmt.Errorf("firewall: domain basis: %w", err)
	}
	out := inventoryBasis{Snapshots: make(map[int64]int64, len(insts)), Versions: make(map[int64]int64, len(insts))}
	for _, i := range insts {
		out.Versions[i.ID] = i.Version
		out.Snapshots[i.ID] = 0
		if i.CurrentSnapshotID != nil {
			out.Snapshots[i.ID] = *i.CurrentSnapshotID
		}
	}
	return out, nil
}

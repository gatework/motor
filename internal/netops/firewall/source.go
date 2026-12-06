package firewall

import (
	"context"
	"fmt"

	finv "github.com/gatework/firemon/inventory"
	"github.com/gatework/netops/parse"
)

type inventory struct {
	native      *finv.Inventory
	names       map[int64]string
	revisions   map[int64]string
	basis       map[int64]int64
	versions    map[int64]int64
	scopes      map[int64]scope
	incomplete  []int64
	contexts    map[int64]int64
	unavailable map[int64]string
}

// inventory loads the firewalls that represent a domain: offline
// instances and the active member of each cluster. Standby members never
// take part in queries or designs.
func (r *Runner) inventory(ctx context.Context, domainID int64) (*inventory, error) {
	insts, err := r.svc.activeInstances(ctx, domainID)
	if err != nil {
		return nil, err
	}
	i := &inventory{names: map[int64]string{}, revisions: map[int64]string{}, basis: map[int64]int64{}, versions: map[int64]int64{}, scopes: map[int64]scope{}}
	i.contexts, i.unavailable, err = r.svc.domainContexts(ctx, domainID)
	if err != nil {
		return nil, err
	}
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
		if !snap.Complete || snap.ParserVersion != parserVersion() || i.unavailable[inst.PolicyContextID] != "" {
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
		p, err := platformOf(fw.Vendor(), parse.Limits{})
		if err != nil {
			return nil, err
		}
		member := finv.Member{Name: key, Firewall: fw, DeclaredRole: finv.RoleActive, Naming: p.Naming}
		members = append(members, member)
		if !sc.all && !sc.networks.IsEmpty() {
			opts.Protections = append(opts.Protections, finv.Protection{Firewall: key, Networks: sc.networks.Prefixes()})
		}
		if err := addZoneBindings(&opts, key, inst, snap, sc); err != nil {
			return nil, err
		}
	}
	i.native, err = finv.New(members, opts)
	return i, err
}

func addZoneBindings(opts *finv.Options, key string, inst Instance, snap Snapshot, sc scope) error {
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
			return err
		}
		opts.Zones = append(opts.Zones, finv.ZoneBinding{Firewall: key, Zone: z, Networks: set.Prefixes(), Protected: sc.zones[z]})
	}
	return nil
}

type inventoryBasis struct {
	Snapshots   map[int64]int64  `json:"snapshots"`
	Versions    map[int64]int64  `json:"versions"`
	Contexts    map[int64]int64  `json:"contexts"`
	Unavailable map[int64]string `json:"unavailable,omitempty"`
}

func (i *inventory) snapshotBasis() inventoryBasis {
	return inventoryBasis{Snapshots: i.basis, Versions: i.versions, Contexts: i.contexts, Unavailable: i.unavailable}
}

// currentBasis returns the snapshots and configuration versions of the
// instances that represent the domain; a switchover changes it.
func (s *Service) currentBasis(ctx context.Context, domainID int64) (inventoryBasis, error) {
	insts, err := s.activeInstances(ctx, domainID, "id", "current_snapshot_id", "version")
	if err != nil {
		return inventoryBasis{}, err
	}
	out := inventoryBasis{Snapshots: make(map[int64]int64, len(insts)), Versions: make(map[int64]int64, len(insts))}
	out.Contexts, out.Unavailable, err = s.domainContexts(ctx, domainID)
	if err != nil {
		return inventoryBasis{}, err
	}
	for _, i := range insts {
		out.Versions[i.ID] = i.Version
		out.Snapshots[i.ID] = 0
		if i.CurrentSnapshotID != nil {
			out.Snapshots[i.ID] = *i.CurrentSnapshotID
		}
	}
	return out, nil
}

// domainContexts also accounts for contexts whose representative has no member
// instance. Omitting one would turn unavailable evidence into a definite verdict.
func (s *Service) domainContexts(ctx context.Context, domainID int64) (map[int64]int64, map[int64]string, error) {
	var rows []struct {
		ID, Version                       int64
		NeedsReview, Represented, Partial bool
	}
	err := s.db.WithContext(ctx).Raw(`SELECT p.id,p.version,p.needs_review,
		bool_or(i.device_id IS NULL OR COALESCE(a.id=c.active_appliance_id,false)) AS represented,
		bool_or((i.device_id IS NULL OR a.id=c.active_appliance_id) AND i.last_incomplete_capture_at IS NOT NULL AND (i.basis_observed_at IS NULL OR i.last_incomplete_capture_at >= i.basis_observed_at)) AS partial
		FROM firewall_instances i JOIN firewall_policy_contexts p ON p.id=i.policy_context_id
		LEFT JOIN firewall_clusters c ON c.id=i.cluster_id
		LEFT JOIN firewall_appliances a ON a.device_id=i.device_id AND a.cluster_id=c.id
		WHERE i.domain_id=? AND i.archived_at IS NULL GROUP BY p.id`, domainID).Scan(&rows).Error
	if err != nil {
		return nil, nil, fmt.Errorf("firewall: domain context evidence: %w", err)
	}
	versions := map[int64]int64{}
	unavailable := map[int64]string{}
	for _, r := range rows {
		versions[r.ID] = r.Version
		switch {
		case r.NeedsReview:
			unavailable[r.ID] = "scope_needs_review"
		case !r.Represented:
			unavailable[r.ID] = "representative_missing"
		case r.Partial:
			unavailable[r.ID] = "latest_capture_incomplete"
		}
	}
	return versions, unavailable, nil
}

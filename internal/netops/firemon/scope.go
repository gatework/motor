package firemon

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"

	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/gatework/motor/internal/platform/database"

	"github.com/gatework/firemon/traffic"
)

// scope is the part of an instance's traffic that queries care about.
type scope struct {
	origin       string
	zones        map[string]bool
	boundedZones map[string]bool
	networks     traffic.AddressSet
	all          bool // no settings: every hit is in scope
}

func newScope(inst Instance, snap Snapshot) scope {
	sc := scope{zones: map[string]bool{}, boundedZones: map[string]bool{}}
	for z := range storedBindings(inst) {
		sc.boundedZones[z] = true
	}
	for z := range zoneRanges(inst.ZoneExclusions) {
		sc.boundedZones[z] = true
	}
	for _, z := range inst.ProtectedZones {
		sc.zones[z] = true
	}
	var nets []string
	zn := effectiveZoneNetworks(inst, snap)
	switch {
	case len(inst.ProtectedNetworks) > 0:
		sc.origin = "networks"
		nets = slices.Clone(inst.ProtectedNetworks)
		for z := range sc.zones {
			nets = append(nets, zn[z]...)
		}
	case len(inst.ProtectedZones) > 0 || inst.ExplicitProtection:
		sc.origin = "zones"
		for z := range sc.zones {
			nets = append(nets, zn[z]...)
		}
	default:
		sc.origin, sc.all = "all", true
		nets = snap.Networks
	}
	sc.networks, _ = addressSet(nets)
	return sc
}

// An explicit binding or exclusion restricts protection to the declared addresses.
func (s scope) coversZone(zone string) bool { return s.zones[zone] && !s.boundedZones[zone] }

func zoneNetworks(snap Snapshot) map[string][]string {
	out := map[string][]string{}
	if len(snap.ZoneNetworks) > 0 {
		_ = json.Unmarshal(snap.ZoneNetworks, &out)
	}
	return out
}

func normalizeNetworks(in []string) ([]string, error) {
	set, err := addressSet(slices.DeleteFunc(slices.Clone(in), func(s string) bool { return strings.TrimSpace(s) == "" }))
	if err != nil {
		return nil, ErrNetworkInvalid
	}
	return formatRanges(set.Ranges()), nil
}

func uniqueSorted(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func storedBindings(inst Instance) map[string][]string { return zoneRanges(inst.ZoneBindings) }

func zoneRanges(raw json.RawMessage) map[string][]string {
	out := map[string][]string{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func zoneChanges(input map[string][]string, stored json.RawMessage) (map[string][]string, error) {
	if input == nil {
		return zoneRanges(stored), nil
	}
	return normalizeZoneBindings(input)
}

func (s *Service) validateSettingsZones(ctx context.Context, inst Instance, zones []string) error {
	if len(zones) == 0 {
		return nil
	}
	snap, err := s.currentSnapshot(ctx, inst)
	if err != nil {
		return err
	}
	if snap == nil {
		return ErrZoneUnknown
	}
	known := zoneNetworks(*snap)
	for _, zone := range zones {
		if _, ok := known[zone]; !ok {
			return ErrZoneUnknown.WithMessage("当前快照中没有安全域 " + zone)
		}
	}
	return nil
}

func normalizeZoneBindings(input map[string][]string) (map[string][]string, error) {
	out := make(map[string][]string, len(input))
	for zone, source := range input {
		networks, err := normalizeNetworks(source)
		if err != nil {
			return nil, err
		}
		if len(networks) > 0 {
			out[zone] = networks
		}
	}
	return out, nil
}

func effectiveZoneNetworks(inst Instance, snap Snapshot) map[string][]string {
	zones := zoneNetworks(snap)
	for zone, nets := range storedBindings(inst) {
		if _, exists := zones[zone]; exists {
			zones[zone] = nets
		}
	}
	for zone, excluded := range zoneRanges(inst.ZoneExclusions) {
		if ns, ok := zones[zone]; ok {
			base, _ := addressSet(ns)
			remove, _ := addressSet(excluded)
			zones[zone] = formatRanges(base.Subtract(remove).Ranges())
		}
	}
	return zones
}

type ownershipRoutesInput struct {
	Version  int64    `json:"version" binding:"required,gt=0"`
	Prefixes []string `json:"prefixes" binding:"required,max=1000,dive,required,max=100"`
}

func (s *Service) setOwnershipRoutes(ctx context.Context, id int64, in ownershipRoutesInput) (Domain, error) {
	if err := updateOwnershipRoutes(s.db.WithContext(ctx), id, in); err != nil {
		return Domain{}, err
	}
	return s.domain(ctx, id)
}

func updateOwnershipRoutes(tx *gorm.DB, id int64, in ownershipRoutesInput) error {
	routes := make([]string, 0, len(in.Prefixes))
	for _, text := range in.Prefixes {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(text))
		if err != nil || prefix != prefix.Masked() {
			return ErrNetworkInvalid
		}
		routes = append(routes, prefix.String())
	}
	routes = uniqueSorted(routes)
	return database.Affected(tx.Model(&Domain{}).Where("id = ? AND version = ?", id, in.Version).
		Updates(map[string]any{"ignored_ownership_routes": pq.StringArray(routes), "version": gorm.Expr("version + 1")}), ErrConflict)

}

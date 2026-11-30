package firewall

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/gatework/firemon/traffic"
)

// scope is the part of an instance's traffic that queries care about.
type scope struct {
	origin   string
	zones    map[string]bool
	networks traffic.AddressSet
	all      bool // no settings: every hit is in scope
}

func newScope(inst Instance, snap Snapshot) scope {
	sc := scope{zones: map[string]bool{}}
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
	case len(inst.ProtectedZones) > 0:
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

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func storedBindings(inst Instance) map[string][]string {
	out := map[string][]string{}
	if len(inst.ZoneBindings) > 0 {
		_ = json.Unmarshal(inst.ZoneBindings, &out)
	}
	return out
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
	return zones
}

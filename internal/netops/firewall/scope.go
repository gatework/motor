package firewall

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/gatework/firemon/flow"
)

// scope is the part of an instance's traffic that queries care about.
type scope struct {
	origin   string
	zones    map[string]bool
	networks flow.AddressSet
	all      bool // no settings: every hit is in scope
}

func newScope(inst Instance, snap Snapshot) scope {
	sc := scope{zones: map[string]bool{}}
	for _, z := range inst.ProtectedZones {
		sc.zones[z] = true
	}
	var ranges []flow.AddressRange
	zn := zoneNetworks(snap)
	switch {
	case len(inst.ProtectedNetworks) > 0:
		sc.origin = "networks"
		ranges = parseRanges(inst.ProtectedNetworks)
		for z := range sc.zones {
			ranges = append(ranges, parseRanges(zn[z])...)
		}
	case len(inst.ProtectedZones) > 0:
		sc.origin = "zones"
		for z := range sc.zones {
			ranges = append(ranges, parseRanges(zn[z])...)
		}
	default:
		sc.origin, sc.all = "all", true
		ranges = parseRanges(snap.Networks)
	}
	sc.networks, _ = flow.NewAddressSet(ranges...)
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
	ranges := make([]flow.AddressRange, 0, len(in))
	for _, s := range in {
		if strings.TrimSpace(s) == "" {
			continue
		}
		r, err := parseRange(s)
		if err != nil {
			return nil, ErrNetworkInvalid.WithMessage("网段格式不正确: " + s)
		}
		ranges = append(ranges, r)
	}
	return normalized(ranges), nil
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

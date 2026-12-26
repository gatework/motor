package assurance

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/gatework/go-netdisco"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/apperr"
)

// Bound fan-out even when an address is reused across many routing tables.
const maxSearchMACs = 32

// sightings joins two independent Netdisco searches to the current inventory.
// Only the caller's subsequent port readback can confirm a candidate path.
func (s *Service) sightings(ctx context.Context, endpoint string) ([]Location, error) {
	key := endpointKey(endpoint)
	if key == "" {
		return nil, apperr.ErrInvalid
	}
	if s.source == nil || !s.source.Configured() {
		return nil, device.ErrSyncNotConfigured
	}
	w := discoveryWindow{source: s.source, now: time.Now(), maxAge: s.cfg.MaxAge}
	owners, err := w.searchOwners(ctx, key)
	if err != nil {
		return nil, err
	}
	var paths []sighting
	for _, mac := range slices.Sorted(maps.Keys(owners)) {
		rows, err := w.searchMAC(ctx, owners[mac])
		if err != nil {
			return nil, err
		}
		if len(paths)+len(rows) > locationLimit {
			return nil, device.ErrNetdiscoUnavailable
		}
		paths = append(paths, rows...)
	}
	if len(paths) == 0 {
		return []Location{}, nil
	}
	ips := make([]string, len(paths))
	for i, p := range paths {
		ips[i] = p.switchIP
	}
	var switches []device.Device
	if err := s.db.WithContext(ctx).Select("id, ip, identity_generation, identity_conflict").Where("ip IN ?", ips).Find(&switches).Error; err != nil {
		return nil, fmt.Errorf("assurance: resolve Netdisco switches: %w", err)
	}
	inventory := make(map[string]device.Device, len(switches))
	for _, d := range switches {
		inventory[d.IP] = d
	}
	out := make([]Location, 0, len(paths))
	for _, p := range paths {
		d, ok := inventory[p.switchIP]
		if !ok {
			continue
		}
		p.DeviceID = d.ID
		p.IdentityGeneration = d.IdentityGeneration
		p.Conflict = p.Conflict || len(owners) != 1 || len(paths) != 1 || d.IdentityConflict
		if p.Conflict || d.IdentityGeneration <= 0 {
			p.Coverage = "partial"
		}
		out = append(out, p.Location)
	}
	return out, nil
}

type sighting struct {
	Location
	switchIP string
}

func (w discoveryWindow) search(ctx context.Context, q string) (netdisco.NodeSearchResult, error) {
	return w.source.Client().Nodes.Search(ctx, netdisco.NodeSearchOptions{Q: q,
		Partial: new(false), ShowVendor: new(false), Archived: new(false), PortContext: new(true)})
}

// An address hit can be a NetBIOS record or a historical binding. Neither
// establishes ownership of the requested IP.
func (w discoveryWindow) searchOwners(ctx context.Context, key string) (map[string]Location, error) {
	base := Location{Source: "netdisco", Path: "local", Coverage: "complete"}
	if ip, _ := netip.ParseAddr(key); !ip.IsValid() {
		base.MAC = key
		return map[string]Location{key: base}, nil
	}
	res, err := w.search(ctx, key)
	if err != nil {
		return nil, err
	}
	if res.Kind() == netdisco.NodeSearchEmpty {
		return map[string]Location{}, nil
	}
	address, ok := res.ByAddress()
	if !ok {
		return nil, netdisco.ErrIdentityMismatch
	}
	owners := map[string]Location{}
	for _, match := range address.MACs {
		row, ok := match.IP()
		if !ok || row.Activity() != netdisco.ActivityCurrent || endpointKey(row.IP) != key {
			continue
		}
		mac := endpointKey(row.MAC)
		if mac == "" {
			continue
		}
		loc := base
		loc.MAC, loc.IP, loc.ObservedAt = mac, key, w.sample(row.TimeLast)
		if _, dup := owners[mac]; dup {
			loc.Conflict = true
		} else if row.VRF != nil {
			loc.VRF = *row.VRF
		}
		if loc.Conflict || row.VRF == nil || loc.ObservedAt == nil {
			loc.Coverage = "partial"
		}
		owners[mac] = loc
		if len(owners) > maxSearchMACs {
			return nil, device.ErrNetdiscoUnavailable
		}
	}
	return owners, nil
}

func (w discoveryWindow) searchMAC(ctx context.Context, owner Location) ([]sighting, error) {
	res, err := w.search(ctx, owner.MAC)
	if err != nil {
		return nil, err
	}
	if res.Kind() == netdisco.NodeSearchEmpty {
		return []sighting{}, nil
	}
	data, ok := res.ByMAC()
	if !ok {
		return nil, netdisco.ErrIdentityMismatch
	}
	var out []sighting
	for _, row := range data.Sightings {
		if row.Activity() != netdisco.ActivityCurrent || endpointKey(row.MAC) != owner.MAC {
			continue
		}
		ip, err := netip.ParseAddr(row.Switch)
		if err != nil || ip.Zone() != "" {
			return nil, netdisco.ErrIdentityMismatch
		}
		p := sighting{Location: owner, switchIP: ip.Unmap().String()}
		p.Port = row.Port
		p.VLAN, err = strconv.Atoi(row.VLAN)
		if err != nil {
			return nil, netdisco.ErrIdentityMismatch
		}
		at := w.sample(row.TimeLast)
		if at == nil || row.NeighborIsDevice != nil && *row.NeighborIsDevice {
			p.Coverage = "partial"
		}
		if at != nil && owner.ObservedAt != nil {
			at = earliest(at, owner.ObservedAt)
		}
		p.ObservedAt = at
		out = append(out, p)
		if len(out) > locationLimit {
			return nil, device.ErrNetdiscoUnavailable
		}
	}
	return out, nil
}

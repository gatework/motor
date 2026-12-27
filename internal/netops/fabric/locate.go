package fabric

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"

	sdk "github.com/gatework/fabric"
	fabricdevice "github.com/gatework/fabric/device"
	"github.com/gatework/fabric/observation"

	"github.com/gatework/motor/internal/netops/assurance"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/apperr"
)

// Locate supplies scoped Fabric evidence to diagnosis. An endpoint is a
// forwarding observation. A configured carrier alone does not prove traffic.
func (s *Service) Locate(ctx context.Context, q assurance.Query) ([]assurance.Location, error) {
	if q.FabricID < 0 || q.DeviceID < 0 || q.VNI < 0 || q.VNI > int(sdk.MaxVNI) || q.VLAN < 0 || q.VLAN > int(sdk.MaxVLAN) || q.CircuitID != 0 {
		return nil, apperr.ErrInvalid
	}
	if q.Endpoint != "" && q.DeviceID == 0 && q.Port == "" {
		return s.locatePaths(ctx, q)
	}
	if q.Endpoint != "" || (q.DeviceID > 0) != (strings.TrimSpace(q.Port) != "") {
		return nil, apperr.ErrInvalid
	}
	if q.DeviceID > 0 {
		var m Member
		err := s.db.WithContext(ctx).Take(&m, "device_id = ?", q.DeviceID).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return []assurance.Location{}, nil
		}
		if err != nil {
			return nil, fmt.Errorf("fabric: locate membership: %w", err)
		}
		if m.FabricID == nil || q.FabricID != 0 && q.FabricID != *m.FabricID {
			return []assurance.Location{}, nil
		}
		q.FabricID = *m.FabricID
		q.Port, _ = fabricdevice.CanonicalInterface(strings.TrimSpace(q.Port))
	} else if q.FabricID == 0 || q.VNI == 0 {
		return nil, apperr.ErrInvalid
	}
	m, err := s.loadModel(ctx, q.FabricID, string(fabricdevice.DimConfig), string(fabricdevice.DimNVEVNIs))
	if err != nil {
		return nil, err
	}
	now := s.now()
	var out []assurance.Location
	for _, d := range m.devices {
		if q.DeviceID == d.ID || q.DeviceID == 0 && roleOf(d) != sdk.RoleSpine {
			out = append(out, m.carriers(d, q, now)...)
		}
	}
	return out, nil
}

func (s *Service) locatePaths(ctx context.Context, q assurance.Query) ([]assurance.Location, error) {
	rows, gaps, err := s.LocateEndpoints(ctx, EndpointFilter{Keyword: q.Endpoint, FabricID: q.FabricID, VNI: q.VNI, VLAN: q.VLAN, VRF: q.VRF})
	if err != nil {
		return nil, err
	}
	missing := map[int64][]string{}
	for _, g := range gaps {
		missing[g.DeviceID] = append(missing[g.DeviceID], g.Dimension)
	}
	var out []assurance.Location
	seen := map[int64]bool{}
	for _, e := range rows {
		l := assurance.Location{DeviceID: e.DeviceID, FabricID: e.FabricID, Source: "fabric", Dimension: e.Source,
			Observations:       e.Observations,
			IdentityGeneration: e.IdentityGeneration, MemberGeneration: e.MemberGeneration, CollectionID: e.CollectionID,
			MAC: e.MAC, IP: e.IP, NextHop: e.NextHop, Port: e.Interface, Bundle: e.Bundle, Members: e.Members, Owners: e.Owners,
			VRF: e.VRF, Coverage: e.Evidence, ObservedAt: &e.ObservedAt, Path: e.Location, Conflict: e.Conflict, Missing: missing[e.DeviceID]}
		if e.VNI != nil {
			l.VNI = *e.VNI
		}
		if e.VLAN != nil {
			l.VLAN = *e.VLAN
		}
		if e.Location != "local" {
			l.Port = ""
		}
		if e.Conflict || e.Location == "unknown" || e.Location == "local" && l.VLAN == 0 {
			l.Coverage = "partial"
		}
		out = append(out, l)
		seen[e.DeviceID] = true
	}
	for _, g := range gaps {
		if !seen[g.DeviceID] && (g.Dimension == "mac_addresses" || g.Dimension == "l2route_macs" || g.Dimension == "l2route_mac_ips" || q.VNI > 0 && g.Dimension == "nve_vnis") {
			out = append(out, assurance.Location{DeviceID: g.DeviceID, FabricID: g.FabricID, Source: "fabric",
				Path: "unknown", Coverage: "missing", Missing: missing[g.DeviceID]})
			seen[g.DeviceID] = true
		}
	}
	return out, nil
}

func (m model) carriers(d device.Device, q assurance.Query, now time.Time) []assurance.Location {
	base := assurance.Location{Source: "fabric", Path: "configured", Dimension: "configuration",
		DeviceID: d.ID, FabricID: m.fabric.ID, IdentityGeneration: d.IdentityGeneration, MemberGeneration: m.generations[d.ID], Port: q.Port}
	o := m.obs[d.ID][string(fabricdevice.DimConfig)]
	sw, _ := switchWithCoverage(d, m.obs[d.ID], m.fabric, now)
	if !sw.Configured() || !sw.Config.MatchesIdentity(sw.Name, sw.Mgmt) {
		base.Coverage, base.Missing = "missing", []string{"configuration"}
		return []assurance.Location{base}
	}
	refs, oldest := references(m.obs[d.ID], m.fabric, now, fabricdevice.DimConfig, fabricdevice.DimNVEVNIs)
	base.Coverage, base.ObservedAt, base.Observations = "complete", &oldest, refs
	if o.CollectionID != nil {
		base.CollectionID = *o.CollectionID
	}
	cfg := sw.Config
	bundles := configuredBundles(cfg)
	domains := observation.BridgeDomains(sw)
	live := liveVLANs(sw, q.VNI)
	var out []assurance.Location
	for _, vlan := range slices.Sorted(maps.Keys(cfg.VLANs)) {
		domain := domains[vlan]
		if q.VNI > 0 && q.VNI != int(cfg.VLANs[vlan].VNI) && !live[vlan] ||
			q.VLAN > 0 && q.VLAN != int(vlan) || q.VRF != "" && q.VRF != domain.VRF && !domain.Conflict {
			continue
		}
		row := base
		row.VLAN, row.VNI, row.VRF = int(vlan), int(domain.VNI), domain.VRF
		if domain.Conflict || cfg.VLANs[vlan].VNI != domain.VNI {
			row.Conflict, row.Coverage = true, "partial"
			row.VNI, row.VRF = 0, ""
		}
		for _, name := range carrierNames(cfg, vlan, q.Port) {
			port := row
			port.Port = name
			port.Bundle, port.Members = bundles.bundle(cfg.Interfaces[name])
			out = append(out, port)
		}
	}
	if len(out) == 0 && q.Port != "" && q.VNI == 0 && q.VLAN == 0 && q.VRF == "" {
		if in, ok := cfg.Interfaces[q.Port]; ok {
			base.Bundle, base.Members = bundles.bundle(in)
		} else {
			base.Coverage, base.Missing = "missing", []string{"interface"}
		}
		out = append(out, base)
	}
	return out
}

// A competing live VNI must surface a partial result for either claim.
// Never assign the disputed VNI to a path.
func liveVLANs(sw *fabricdevice.Switch, vni int) map[sdk.VLAN]bool {
	if vni == 0 || !sw.Has(fabricdevice.DimNVEVNIs) {
		return nil
	}
	live := make(map[sdk.VLAN]bool)
	for _, row := range sw.State.NVEVNIs {
		if row.Layer != "L2" || int(row.VNI) != vni {
			continue
		}
		if vlan, err := sdk.ParseVLAN(row.Domain); err == nil {
			live[vlan] = true
		}
	}
	return live
}

// For one port use the aggregate's policy. For a whole segment share the
// same affected-port calculation as change review, excluding absent SVIs.
func carrierNames(cfg *fabricdevice.Config, vlan sdk.VLAN, port string) []string {
	if port != "" {
		in, exists := cfg.Interfaces[port]
		if in.ChannelGroup > 0 {
			in = cfg.Interfaces["port-channel"+strconv.Itoa(in.ChannelGroup)]
		}
		if exists && (in.Carries(vlan) || port == vlan.SVI()) {
			return []string{port}
		}
		return nil
	}
	ports := affectedPorts(cfg, vlan, nil)
	return slices.DeleteFunc(ports, func(name string) bool {
		_, exists := cfg.Interfaces[name]
		return !exists
	})
}

type bundlesByName map[string][]string

func configuredBundles(cfg *fabricdevice.Config) bundlesByName {
	out := bundlesByName{}
	for name, in := range cfg.Interfaces {
		if in.ChannelGroup > 0 {
			group := "port-channel" + strconv.Itoa(in.ChannelGroup)
			out[group] = append(out[group], name)
		}
	}
	for _, ports := range out {
		slices.SortFunc(ports, fabricdevice.ComparePorts)
	}
	return out
}

func (b bundlesByName) bundle(in fabricdevice.Interface) (string, []string) {
	switch {
	case in.ChannelGroup > 0:
		name := "port-channel" + strconv.Itoa(in.ChannelGroup)
		return name, b[name]
	case in.Kind == fabricdevice.KindPortChannel:
		return in.Name, b[in.Name]
	}
	return "", nil
}

package fabric

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	fabricdevice "github.com/gatework/fabric/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/motor/internal/netops/device"
)

var errNoConfiguration = errors.New("fabric: no complete configuration evidence")

// observationFormat distinguishes typed SDK evidence from older records.
const observationFormat = 1

type storedObservation struct {
	Format int              `json:"format"`
	Facts  json.RawMessage  `json:"facts"`
	Issues []evidence.Issue `json:"issues,omitempty"`
}

type collectedDimension struct {
	status evidence.Status
	at     time.Time
	facts  any
	issues []evidence.Issue
}

type observationsByDimension map[evidence.Dimension]collectedDimension

// dimensions returns the vendor probes selected by the collection mode.
func dimensions(m Mode) []evidence.Dimension {
	var out []evidence.Dimension
	for _, d := range fabricdevice.Dimensions() {
		if m == ModeAll || (m == ModeConfiguration) == (d == fabricdevice.DimConfig) {
			out = append(out, d)
		}
	}
	return out
}

// dimensionName keeps the operator-facing names independent of SDK identifiers.
func dimensionName(dim evidence.Dimension) string {
	switch dim {
	case fabricdevice.DimCDP:
		return "cdp_neighbors"
	case fabricdevice.DimBGP:
		return "bgp_neighbors"
	case fabricdevice.DimOSPF:
		return "ospf_neighbors"
	case fabricdevice.DimMACs:
		return "mac_addresses"
	case fabricdevice.DimL2Routes:
		return "l2route_macs"
	case fabricdevice.DimMACIPs:
		return "l2route_mac_ips"
	default:
		return string(dim)
	}
}

// observations accepts only batches still bound to this roster. Join live
// inventory and compare the caller's snapshot as well to close a read race.
func (s *Service) observations(ctx context.Context, m model, dims ...string) (map[int64]map[string]Observation, error) {
	out := map[int64]map[string]Observation{}
	if len(m.devices) == 0 {
		return out, nil
	}
	identities := make(map[int64]int64, len(m.devices))
	for _, d := range m.devices {
		if !d.IdentityConflict {
			identities[d.ID] = d.IdentityGeneration
		}
	}
	q := s.db.WithContext(ctx).Table("fabric_observations AS o").Select("o.*").
		Joins("JOIN fabric_members m ON m.device_id = o.device_id AND m.fabric_id = o.fabric_id AND m.generation = o.member_generation").
		Joins("JOIN devices d ON d.id = o.device_id AND d.identity_generation = o.identity_generation AND NOT d.identity_conflict").
		Joins("LEFT JOIN fabric_refreshes r ON r.device_id = o.device_id AND r.fabric_id = o.fabric_id AND r.member_generation = o.member_generation AND r.identity_generation = o.identity_generation").
		Where("r.invalidated_at IS NULL OR o.observed_at > r.invalidated_at").
		Joins("JOIN fabric_collections c ON c.id = o.collection_id AND c.fabric_id = o.fabric_id").
		Joins("JOIN fabric_collections a ON a.id = o.attempt_collection_id AND a.fabric_id = o.fabric_id").
		Joins("JOIN fabric_collection_targets t ON t.collection_id = c.id AND t.device_id = o.device_id AND t.member_generation = o.member_generation AND t.identity_generation = o.identity_generation").
		Joins("JOIN fabric_collection_targets attempt ON attempt.collection_id = a.id AND attempt.device_id = o.device_id AND attempt.member_generation = o.member_generation AND attempt.identity_generation = o.identity_generation").
		Where("o.fabric_id = ? AND t.device_name = d.name AND (t.device_ip = host(d.ip) OR t.device_ip = d.ip::text)", m.fabric.ID)
	if len(dims) > 0 {
		q = q.Where("o.dimension IN ?", dims)
	}
	var rows []Observation
	if err := q.Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("fabric: load observations: %w", err)
	}
	for _, o := range rows {
		if m.generations[o.DeviceID] != o.MemberGeneration || identities[o.DeviceID] != o.IdentityGeneration {
			continue
		}
		if out[o.DeviceID] == nil {
			out[o.DeviceID] = map[string]Observation{}
		}
		out[o.DeviceID][o.Dimension] = o
	}
	return out, nil
}

// effectiveStatus downgrades evidence that cannot vouch for the present:
// complete evidence whose latest attempt failed, or which is older than
// twice its collection interval, counts as partial.
func effectiveStatus(o Observation, f Fabric, now time.Time) evidence.Status {
	status := evidence.Status(o.Status)
	if status.Usable() {
		var format struct {
			Format int `json:"format"`
		}
		if err := json.Unmarshal(o.Data, &format); err != nil || format.Format != observationFormat {
			return evidence.StatusNotRequested
		}
	}
	if status != evidence.StatusComplete {
		return status
	}
	interval := time.Duration(f.RuntimeMinutes) * time.Minute
	if o.Dimension == string(fabricdevice.DimConfig) {
		interval = time.Duration(f.ConfigMinutes) * time.Minute
	}
	if o.AttemptStatus != string(evidence.StatusComplete) || o.ObservedAt.After(now) || o.AttemptedAt.After(now) ||
		!o.AttemptedAt.IsZero() && o.AttemptedAt.Before(o.ObservedAt) || now.Sub(o.ObservedAt) > 2*interval {
		return evidence.StatusPartial
	}
	return status
}

// typedDevice reconstructs a switch from its independently timestamped dimensions.
func typedDevice(d device.Device, obs map[string]Observation, f Fabric, now time.Time) *fabricdevice.Switch {
	sw, usable := switchWithCoverage(d, obs, f, now)
	if !usable {
		return nil
	}
	return sw
}

func switchWithCoverage(d device.Device, obs map[string]Observation, f Fabric, now time.Time) (*fabricdevice.Switch, bool) {
	sw := &fabricdevice.Switch{Identity: switchIdentity(d, f.Code)}
	included := false
	for _, dim := range fabricdevice.Dimensions() {
		o, ok := obs[string(dim)]
		if !ok {
			continue
		}
		status := effectiveStatus(o, f, now)
		sw.Coverage = sw.Coverage.With(dim, status)
		if !status.Usable() {
			continue
		}
		var so storedObservation
		if err := json.Unmarshal(o.Data, &so); err != nil || json.Unmarshal(so.Facts, dimensionFacts(sw, dim)) != nil ||
			dim == fabricdevice.DimConfig && sw.Config == nil {
			sw.Coverage = sw.Coverage.With(dim, evidence.StatusFailed)
			continue
		}
		if len(so.Issues) > 0 {
			if sw.Issues == nil {
				sw.Issues = make(map[evidence.Dimension][]evidence.Issue)
			}
			sw.Issues[dim] = so.Issues
		}
		included = true
	}
	return sw, included
}

func switchIdentity(d device.Device, region string) fabricdevice.Identity {
	addr, _ := netip.ParseAddr(hostOf(d))
	return fabricdevice.Identity{Name: d.Name, Mgmt: addr, Model: d.Model, Region: region, Role: roleOf(d)}
}

// configuration returns complete current configuration evidence for planning.
func configuration(o Observation, f Fabric, now time.Time) (*fabricdevice.Config, error) {
	if !effectiveStatus(o, f, now).Complete() {
		return nil, errNoConfiguration
	}
	var so storedObservation
	var cfg *fabricdevice.Config
	if err := json.Unmarshal(o.Data, &so); err != nil || json.Unmarshal(so.Facts, &cfg) != nil ||
		cfg == nil || !evidence.Digest(cfg.Fingerprint).Valid() {
		return nil, errNoConfiguration
	}
	return cfg, nil
}

// dimensionFacts points at the typed facts a single observation can replace.
func dimensionFacts(sw *fabricdevice.Switch, dim evidence.Dimension) any {
	switch dim {
	case fabricdevice.DimConfig:
		return &sw.Config
	case fabricdevice.DimCDP:
		return &sw.State.Neighbors
	case fabricdevice.DimNVEPeers:
		return &sw.State.NVEPeers
	case fabricdevice.DimNVEVNIs:
		return &sw.State.NVEVNIs
	case fabricdevice.DimBGP:
		return &sw.State.BGP
	case fabricdevice.DimOSPF:
		return &sw.State.OSPF
	case fabricdevice.DimVPC:
		return &sw.State.VPC
	case fabricdevice.DimInterfaces:
		return &sw.State.Interfaces
	case fabricdevice.DimPortChannels:
		return &sw.State.PortChannels
	case fabricdevice.DimMACs:
		return &sw.State.MACs
	case fabricdevice.DimL2Routes:
		return &sw.State.L2Routes
	case fabricdevice.DimMACIPs:
		return &sw.State.MACIPs
	default:
		return nil
	}
}

// hostOf returns the canonical address the SDK identifies a device by.
func hostOf(d device.Device) string {
	if a, err := netip.ParseAddr(d.IP); err == nil {
		return a.String()
	}
	if p, err := netip.ParsePrefix(d.IP); err == nil {
		return p.Addr().String()
	}
	return d.IP
}

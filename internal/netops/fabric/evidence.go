package fabric

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	fabricdevice "github.com/gatework/fabric/device"
	fabricplan "github.com/gatework/fabric/plan"
	"github.com/gatework/netops/evidence"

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

// storeSnapshot records each attempt and preserves older usable evidence
// for failed dimensions.
func (s *Service) storeSnapshot(ctx context.Context, collectionID, deviceID int64, snap observationsByDimension) error {
	now := s.now()
	for dim, o := range snap {
		facts, err := json.Marshal(o.facts)
		if err != nil {
			return fmt.Errorf("fabric: encode %s facts: %w", dim, err)
		}
		body, err := json.Marshal(storedObservation{Format: observationFormat, Facts: facts, Issues: o.issues})
		if err != nil {
			return fmt.Errorf("fabric: encode observation %s: %w", dim, err)
		}
		observedAt := o.at
		if observedAt.IsZero() {
			observedAt = now
		}
		err = s.db.WithContext(ctx).Exec(`
INSERT INTO fabric_observations AS o (device_id, dimension, status, observation, observed_at, collection_id, attempted_at, attempt_status)
VALUES (?, ?, ?, ?::jsonb, ?, ?, ?, ?)
ON CONFLICT (device_id, dimension) DO UPDATE SET
    attempted_at = EXCLUDED.attempted_at, attempt_status = EXCLUDED.attempt_status,
    status        = CASE WHEN EXCLUDED.status <> 'failed' OR o.status = 'failed' THEN EXCLUDED.status ELSE o.status END,
    observation   = CASE WHEN EXCLUDED.status <> 'failed' OR o.status = 'failed' THEN EXCLUDED.observation ELSE o.observation END,
    observed_at   = CASE WHEN EXCLUDED.status <> 'failed' OR o.status = 'failed' THEN EXCLUDED.observed_at ELSE o.observed_at END,
    collection_id = CASE WHEN EXCLUDED.status <> 'failed' OR o.status = 'failed' THEN EXCLUDED.collection_id ELSE o.collection_id END`,
			deviceID, string(dim), o.status.String(), string(body), observedAt, collectionID, now, o.status.String()).Error
		if err != nil {
			return fmt.Errorf("fabric: store observation %d/%s: %w", deviceID, dim, err)
		}
	}
	return nil
}

// observations loads the stored evidence of devices, keyed by device and
// dimension.
func (s *Service) observations(ctx context.Context, deviceIDs []int64, dims ...string) (map[int64]map[string]Observation, error) {
	out := map[int64]map[string]Observation{}
	if len(deviceIDs) == 0 {
		return out, nil
	}
	q := s.db.WithContext(ctx).Where("device_id IN ?", deviceIDs)
	if len(dims) > 0 {
		q = q.Where("dimension IN ?", dims)
	}
	var rows []Observation
	if err := q.Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("fabric: load observations: %w", err)
	}
	for _, o := range rows {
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
	if o.AttemptStatus == string(evidence.StatusFailed) || now.Sub(o.ObservedAt) > 2*interval {
		return evidence.StatusPartial
	}
	return status
}

// typedDevice reconstructs a switch from its independently timestamped dimensions.
func typedDevice(d device.Device, obs map[string]Observation, f Fabric, now time.Time) *fabricdevice.Switch {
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
		if err := json.Unmarshal(o.Data, &so); err != nil || json.Unmarshal(so.Facts, dimensionFacts(sw, dim)) != nil {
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
	if !included {
		return nil
	}
	return sw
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
		cfg == nil || !fabricplan.Fingerprint(cfg).Valid() {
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

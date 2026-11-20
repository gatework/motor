package fabric

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/gatework/go-netops/evidence"
	vxlan "github.com/gatework/go-vxlan"
	vfabric "github.com/gatework/go-vxlan/fabric"

	"github.com/gatework/motor/internal/netops/device"
)

var errNoConfiguration = errors.New("fabric: no complete configuration evidence")

// storedObservation is the persisted shape of a go-vxlan observation.
type storedObservation struct {
	Status   evidence.Status   `json:"status"`
	Records  []json.RawMessage `json:"records"`
	Issues   []json.RawMessage `json:"issues"`
	Evidence []json.RawMessage `json:"evidence"`
}

// dimensions returns the go-vxlan dimensions a collection mode reads.
func dimensions(m Mode) []string {
	var out []string
	for _, d := range vfabric.Dimensions() {
		isConfig := d == vfabric.DimConfiguration
		if m == ModeAll || (m == ModeConfiguration) == isConfig {
			out = append(out, string(d))
		}
	}
	return out
}

// storeSnapshot records every device dimension of a snapshot. A failed
// dimension only updates the attempt; earlier usable evidence stays.
func (s *Service) storeSnapshot(ctx context.Context, collectionID, deviceID int64, snap vxlan.Snapshot) error {
	now := s.now()
	for _, dim := range vfabric.Dimensions() {
		o, ok := snap.Dimensions[string(dim)]
		if !ok {
			continue
		}
		body, err := json.Marshal(o)
		if err != nil {
			return fmt.Errorf("fabric: encode observation %s: %w", dim, err)
		}
		observedAt := now
		if o.CompletedAt != nil {
			observedAt = *o.CompletedAt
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
			deviceID, string(dim), o.Status, string(body), observedAt, collectionID, now, o.Status).Error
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
	if status != evidence.StatusComplete {
		return status
	}
	interval := time.Duration(f.RuntimeMinutes) * time.Minute
	if o.Dimension == string(vfabric.DimConfiguration) {
		interval = time.Duration(f.ConfigMinutes) * time.Minute
	}
	if o.AttemptStatus == string(evidence.StatusFailed) || now.Sub(o.ObservedAt) > 2*interval {
		return evidence.StatusPartial
	}
	return status
}

// typedDevice builds the go-vxlan model of one device from its stored
// evidence, or nil when there is none.
func typedDevice(d device.Device, obs map[string]Observation, f Fabric, now time.Time) *vfabric.Device {
	if len(obs) == 0 {
		return nil
	}
	dims := map[evidence.Dimension]vfabric.Observed{}
	for name, o := range obs {
		var so storedObservation
		if err := json.Unmarshal(o.Data, &so); err != nil {
			continue
		}
		dims[evidence.Dimension(name)] = vfabric.Observed{
			Status: effectiveStatus(o, f, now), Records: so.Records, Issues: so.Issues, Evidence: so.Evidence,
		}
	}
	return vfabric.NewDevice(vfabric.Identity{Host: hostOf(d), Name: d.Name, Model: d.Model}, dims)
}

// configuration returns a device's configuration evidence as the exact
// record go-vxlan fingerprints and as the typed model. It fails unless the
// evidence is complete and current.
func configuration(o Observation, f Fabric, now time.Time) (vxlan.Record, *vfabric.Configuration, error) {
	if effectiveStatus(o, f, now) != evidence.StatusComplete {
		return nil, nil, errNoConfiguration
	}
	var so storedObservation
	if err := json.Unmarshal(o.Data, &so); err != nil || len(so.Records) != 1 {
		return nil, nil, errNoConfiguration
	}
	return decodeConfiguration(so.Records[0])
}

// decodeConfiguration decodes one configuration record, keeping exact
// numbers for the fingerprint and rejecting unmodeled facts.
func decodeConfiguration(raw []byte) (vxlan.Record, *vfabric.Configuration, error) {
	record, err := vxlan.DecodeDocument(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("fabric: decode configuration: %w", err)
	}
	typed, err := vfabric.DecodeConfiguration(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("fabric: model configuration: %w", err)
	}
	if !typed.Complete() {
		return nil, nil, errNoConfiguration
	}
	return record, typed, nil
}

// hostOf returns the canonical address go-vxlan identifies a device by.
func hostOf(d device.Device) string {
	if a, err := netip.ParseAddr(d.IP); err == nil {
		return a.String()
	}
	if p, err := netip.ParsePrefix(d.IP); err == nil {
		return p.Addr().String()
	}
	return d.IP
}

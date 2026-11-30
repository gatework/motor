package firewall

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"
)

// InstanceView is an instance with its device and current snapshot state.
type InstanceView struct {
	Instance

	DeviceName  string `json:"deviceName"`
	DeviceIP    string `json:"deviceIp"`
	ClusterName string `json:"clusterName"`
	// Role is active or standby for a cluster member, empty offline. Only
	// active contexts take part in queries, designs and deployments.
	Role             string              `json:"role"`
	SnapshotComplete *bool               `json:"snapshotComplete"`
	SnapshotAt       *time.Time          `json:"snapshotAt"`
	LatestSnapshot   *observationSummary `json:"latestSnapshot"`
	BasisUsable      bool                `json:"basisUsable"`
	BasisReason      string              `json:"basisReason"`
	ScopeNeedsReview bool                `json:"scopeNeedsReview"`
}

type observationSummary struct {
	ID        int64     `json:"id"`
	Complete  bool      `json:"complete"`
	CreatedAt time.Time `json:"createdAt"`
}

func (s *Service) views(ctx context.Context, list []Instance) ([]InstanceView, error) {
	out := make([]InstanceView, len(list))
	if len(list) == 0 {
		return out, nil
	}
	var deviceIDs, snapIDs, clusterIDs, policyIDs []int64
	for _, i := range list {
		policyIDs = append(policyIDs, i.PolicyContextID)
		if i.LatestSnapshotID != nil {
			snapIDs = append(snapIDs, *i.LatestSnapshotID)
		}
		if i.DeviceID != nil {
			deviceIDs = append(deviceIDs, *i.DeviceID)
		}
		if i.ClusterID != nil {
			clusterIDs = append(clusterIDs, *i.ClusterID)
		}
		if i.CurrentSnapshotID != nil {
			snapIDs = append(snapIDs, *i.CurrentSnapshotID)
		}
	}
	devs, err := s.deviceNames(ctx, deviceIDs)
	if err != nil {
		return nil, err
	}
	clusters, err := s.clusterHeads(ctx, clusterIDs)
	if err != nil {
		return nil, err
	}
	snaps := map[int64]Snapshot{}
	if len(snapIDs) > 0 {
		var rows []Snapshot
		if err := s.db.WithContext(ctx).Select("id, complete, created_at, captured_at,parser_version").Where("id IN ?", snapIDs).
			Find(&rows).Error; err != nil {
			return nil, fmt.Errorf("firewall: instance snapshots: %w", err)
		}
		for _, sn := range rows {
			snaps[sn.ID] = sn
		}
	}
	var disputed []int64
	if err := s.db.WithContext(ctx).Model(&PolicyContext{}).Where("id IN ? AND needs_review", policyIDs).Pluck("id", &disputed).Error; err != nil {
		return nil, fmt.Errorf("firewall: load scope review: %w", err)
	}
	for n, i := range list {
		out[n] = memberView(i, devs, clusters, snaps, slices.Contains(disputed, i.PolicyContextID))
	}
	return out, nil
}

func memberView(i Instance, devs map[int64]deviceName, clusters map[int64]clusterHead, snaps map[int64]Snapshot, disputed bool) InstanceView {
	v := InstanceView{Instance: i, ScopeNeedsReview: disputed}
	if i.LatestSnapshotID != nil {
		if sn, ok := snaps[*i.LatestSnapshotID]; ok {
			v.LatestSnapshot = &observationSummary{sn.ID, sn.Complete, sn.CreatedAt}
		}
	}
	if i.DeviceID != nil {
		d := devs[*i.DeviceID]
		v.DeviceName, v.DeviceIP = d.Name, d.IP
	}
	if i.ClusterID != nil {
		c := clusters[*i.ClusterID]
		v.ClusterName = c.Name
		if c.ActiveDevice > 0 && i.ArchivedAt == nil {
			v.Role = RoleStandby
		}
		if i.ArchivedAt == nil && i.DeviceID != nil && *i.DeviceID == c.ActiveDevice {
			v.Role = RoleActive
		}
	}
	if i.CurrentSnapshotID != nil {
		if sn, ok := snaps[*i.CurrentSnapshotID]; ok {
			v.SnapshotComplete, v.SnapshotAt = &sn.Complete, cmp.Or(i.BasisObservedAt, sn.CapturedAt, &sn.CreatedAt)
		}
	}
	v.BasisReason = basisReason(i, snapshotFor(i, snaps), v.ScopeNeedsReview)
	v.BasisUsable = v.BasisReason == ""
	return v
}

func snapshotFor(i Instance, snapshots map[int64]Snapshot) Snapshot {
	if i.CurrentSnapshotID == nil {
		return Snapshot{}
	}
	return snapshots[*i.CurrentSnapshotID]
}

// basisReason is shared by the member view and HA digest comparison.
func basisReason(i Instance, snap Snapshot, disputed bool) string {
	switch {
	case i.ArchivedAt != nil:
		return "archived"
	case disputed:
		return "scope_needs_review"
	case i.CurrentSnapshotID == nil || !snap.Complete:
		return "no_complete_snapshot"
	case snap.ParserVersion != parserVersion():
		return "parser_version_changed"
	case i.LastIncompleteCaptureAt != nil && (i.BasisObservedAt == nil || !i.LastIncompleteCaptureAt.Before(*i.BasisObservedAt)):
		return "latest_capture_incomplete"
	default:
		return ""
	}
}

type deviceName struct {
	ID       int64
	Name, IP string
}

func (s *Service) deviceNames(ctx context.Context, ids []int64) (map[int64]deviceName, error) {
	out := map[int64]deviceName{}
	if len(ids) == 0 {
		return out, nil
	}
	var rows []deviceName
	if err := s.db.WithContext(ctx).Table("devices").Select("id, name, host(ip) AS ip").
		Where("id IN ?", ids).Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("firewall: instance devices: %w", err)
	}
	for _, d := range rows {
		out[d.ID] = d
	}
	return out, nil
}

// clusterHead is a cluster's name and the device of its active member.
type clusterHead struct {
	ID           int64
	Name         string
	ActiveDevice int64
}

func (s *Service) clusterHeads(ctx context.Context, ids []int64) (map[int64]clusterHead, error) {
	out := map[int64]clusterHead{}
	if len(ids) == 0 {
		return out, nil
	}
	var rows []clusterHead
	if err := s.db.WithContext(ctx).Table("firewall_clusters c").
		Select("c.id, c.name, a.device_id AS active_device").Joins("LEFT JOIN firewall_appliances a ON a.id = c.active_appliance_id").
		Where("c.id IN ?", ids).Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("firewall: instance clusters: %w", err)
	}
	for _, c := range rows {
		out[c.ID] = c
	}
	return out, nil
}

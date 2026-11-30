package firewall

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/motor/internal/platform/apperr"
)

var errUnverified = apperr.New(apperr.KindConflict, "firewall.unverified_change", "设计依据已变更或变更未通过验证，请重新分析")

// ReviewedChange is the immutable configuration change for one selected instance.
type ReviewedChange struct {
	InstanceID      int64    `json:"instanceId"`
	SnapshotID      int64    `json:"snapshotId"`
	DeviceID        int64    `json:"deviceId"`
	HA              bool     `json:"ha"`
	PolicyContextID int64    `json:"policyContextId"`
	Vendor          string   `json:"vendor"`
	Baseline        string   `json:"baseline"`
	Expected        string   `json:"expected"`
	Commands        []string `json:"commands"`
}

// ReviewedChange regenerates the selected change from its current source and
// compares both proof fingerprints and rendered commands with the saved review.
func (r *Runner) ReviewedChange(ctx context.Context, actor, draftID, version, instanceID int64) (ReviewedChange, error) {
	view, err := r.svc.Draft(ctx, actor, draftID)
	if err != nil {
		return ReviewedChange{}, err
	}
	if view.Status != JobSucceeded || view.Version != version || view.Stale {
		return ReviewedChange{}, errUnverified
	}
	var saved DraftResult
	if err := json.Unmarshal(view.Result, &saved); err != nil || !saved.Verified {
		return ReviewedChange{}, errUnverified
	}
	changes, err := r.design(ctx, draftID)
	if err != nil {
		return ReviewedChange{}, err
	}
	var fresh DraftResult
	raw, ok := changes["result"].(json.RawMessage)
	if !ok || json.Unmarshal(raw, &fresh) != nil || !fresh.Verified {
		return ReviewedChange{}, errUnverified
	}
	old := selectedPlan(saved, instanceID)
	current := selectedPlan(fresh, instanceID)
	if old == nil || current == nil || old.SnapshotID != current.SnapshotID || old.Plan.Proof != current.Plan.Proof || !slices.Equal(old.Plan.Commands, current.Plan.Commands) {
		return ReviewedChange{}, errUnverified
	}
	inst, err := r.svc.instance(ctx, r.svc.db, instanceID)
	if err != nil {
		return ReviewedChange{}, err
	}
	if inst.DeviceID == nil {
		return ReviewedChange{}, ErrOfflineInstance
	}
	// Only a cluster's active member is written to; this check runs again
	// when the approved deployment executes, so a switchover in between
	// stops it.
	active, err := r.svc.isActive(ctx, inst.ID)
	if err != nil {
		return ReviewedChange{}, err
	}
	if !active {
		return ReviewedChange{}, ErrNotActive
	}
	if inst.Context != "" {
		return ReviewedChange{}, errUnverified.WithMessage("当前设备适配器无法证明命名上下文的命令写入范围")
	}
	ha, err := r.svc.writeRole(ctx, inst)
	if err != nil {
		return ReviewedChange{}, err
	}
	if inst.CurrentSnapshotID == nil || *inst.CurrentSnapshotID != current.SnapshotID {
		return ReviewedChange{}, errUnverified
	}
	proof := current.Plan.Proof
	commands := slices.Clone(current.Plan.Commands)
	if inst.Vendor == "hillstone" {
		commands = append([]string{"configure"}, commands...)
		commands = append(commands, "exit")
	}
	return ReviewedChange{InstanceID: inst.ID, PolicyContextID: inst.PolicyContextID, HA: ha, SnapshotID: current.SnapshotID, DeviceID: *inst.DeviceID, Vendor: inst.Vendor, Baseline: proof.BaseDigest, Expected: proof.ResultDigest, Commands: commands}, nil
}

func selectedPlan(result DraftResult, id int64) *DraftDevice {
	for i := range result.Devices {
		d := &result.Devices[i]
		if p := d.Plan; d.InstanceID == id && p != nil && p.Verified && len(p.Commands) > 0 && p.Proof.BaseDigest != "" && p.Proof.ResultDigest != "" && p.Proof.TargetSatisfied && p.Proof.OutsidePreserved && p.Proof.NATUnchanged {
			return d
		}
	}
	return nil
}

// CheckConfiguration compares live vendor evidence with the verified plan.
func (r *Runner) CheckConfiguration(ctx context.Context, change ReviewedChange, text string, after bool) error {
	fw, err := parseConfig(ctx, Instance{Vendor: change.Vendor}, text, r.svc.cfg.MaxConfigBytes)
	if err != nil {
		return err
	}
	want := change.Baseline
	if after {
		want = change.Expected
	}
	if len(fw.Config().Diagnostics) > 0 || len(fw.Issues()) > 0 || fw.Fingerprint() != want {
		return errUnverified
	}
	return nil
}

// writeRole checks both sides of HA. An empty or conflicting observation
// blocks a write even while the selected member still represents policy queries.
func (s *Service) writeRole(ctx context.Context, inst Instance) (bool, error) {
	var members []Appliance
	if inst.ClusterID == nil || inst.DeviceID == nil {
		return false, ErrNotActive
	}
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var c Cluster
		if err := tx.Clauses(clause.Locking{Strength: "SHARE"}).Take(&c, *inst.ClusterID).Error; err != nil {
			return notFound(err, ErrClusterNotFound, "lock representative")
		}
		if c.RetiredAt != nil || c.ActiveApplianceID == 0 {
			return ErrNotActive
		}
		if err := tx.Select("id", "device_id", "observed_role").Where("cluster_id = ? AND state = ?", c.ID, ApplianceManaged).Find(&members).Error; err != nil {
			return fmt.Errorf("firewall: check HA roles: %w", err)
		}
		if !slices.ContainsFunc(members, func(m Appliance) bool { return m.ID == c.ActiveApplianceID && m.DeviceID == *inst.DeviceID }) {
			return ErrNotActive
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	if len(members) == 1 {
		if members[0].ObservedRole == RoleStandby {
			return false, ErrNotActive
		}
		return members[0].ObservedRole == RoleActive, nil
	}
	for _, m := range members {
		want := RoleStandby
		if m.DeviceID == *inst.DeviceID {
			want = RoleActive
		}
		if m.ObservedRole != want {
			return true, ErrNotActive.WithMessage("主备角色尚未核实或与人工选择冲突")
		}
	}
	return true, nil
}

// CheckLiveRole verifies the representative again on the leased session.
func (r *Runner) CheckLiveRole(ctx context.Context, change ReviewedChange, sess roleSession) error {
	if change.HA && haRole(ctx, sess, change.Vendor) != RoleActive {
		return ErrNotActive
	}
	return nil
}

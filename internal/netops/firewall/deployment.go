package firewall

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/gatework/motor/internal/platform/apperr"
)

var errUnverified = apperr.New(apperr.KindConflict, "firewall.unverified_change", "设计依据已变更或变更未通过验证，请重新分析")

// ReviewedChange is the immutable configuration change for one selected instance.
type ReviewedChange struct {
	InstanceID int64    `json:"instanceId"`
	SnapshotID int64    `json:"snapshotId"`
	DeviceID   int64    `json:"deviceId"`
	Vendor     string   `json:"vendor"`
	Baseline   string   `json:"baseline"`
	Expected   string   `json:"expected"`
	Commands   []string `json:"commands"`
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
	if inst.CurrentSnapshotID == nil || *inst.CurrentSnapshotID != current.SnapshotID {
		return ReviewedChange{}, errUnverified
	}
	proof := current.Plan.Proof
	commands := slices.Clone(current.Plan.Commands)
	if inst.Vendor == "hillstone" {
		commands = append([]string{"configure"}, commands...)
		commands = append(commands, "exit")
	}
	return ReviewedChange{InstanceID: inst.ID, SnapshotID: current.SnapshotID, DeviceID: *inst.DeviceID, Vendor: inst.Vendor, Baseline: proof.BaseDigest, Expected: proof.ResultDigest, Commands: commands}, nil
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

package fabric

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hibiken/asynq"
	"gorm.io/gorm"

	sdk "github.com/gatework/fabric"
	fabricdevice "github.com/gatework/fabric/device"
	"github.com/gatework/fabric/review"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/assurance"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/database"
)

const maxReceiptOutput = 64 << 10

var errConfigurationUnreadable = errors.New("fabric: configuration not read completely")

// outcome is what happened to one change target.
type outcome struct {
	status            ChangeTargetStatus
	code              string
	verified          bool
	runtime, business string
	started, observed time.Time
}

// change executes one change: fabric lock, claim, then each target in
// order. The first target that does not succeed stops the rest.
func (r *Runner) change(ctx context.Context, t *asynq.Task) error {
	var p idPayload
	if err := json.Unmarshal(t.Payload(), &p); err != nil {
		return fmt.Errorf("fabric: decode change: %w: %w", err, asynq.SkipRetry)
	}
	ch, err := r.svc.loadChange(r.svc.db.WithContext(ctx), p.ID)
	if errors.Is(err, ErrChangeNotFound) || (err == nil && (ch.Status != ChangeQueued || ch.CancelRequested)) {
		return nil
	}
	if err != nil {
		return err
	}
	holder := "fabric.change:" + strconv.FormatInt(ch.ID, 10)
	if err := r.leases.LockFabric(ctx, ch.FabricID, holder, r.svc.changeBudget(ch.TargetCount)); err != nil {
		if errors.Is(err, access.ErrFabricBusy) {
			return nil // left queued; recovery re-enqueues once the fabric is free
		}
		return fmt.Errorf("fabric: lock for change %d: %w", ch.ID, err)
	}
	defer r.unlock(ctx, ch.FabricID, holder)
	now := r.svc.now()
	res := r.svc.db.WithContext(ctx).Model(&Change{}).
		Where("id = ? AND status = ? AND NOT cancel_requested", ch.ID, ChangeQueued).
		Updates(map[string]any{"status": ChangeRunning, "started_at": now, "updated_at": now})
	if res.Error != nil {
		return fmt.Errorf("fabric: claim change %d: %w", ch.ID, res.Error)
	}
	if res.RowsAffected == 0 {
		return nil
	}
	if !ch.approvedAt(now) {
		return r.closeChange(ctx, ch.ID, "approval_window_closed")
	}
	// A queued batch may predate a plan-format upgrade. Reject it before
	// the first session if even one later target would fail validation.
	if err := verifyDraftPlans(r.svc.db.WithContext(ctx), ch); err != nil {
		if errors.Is(err, errPlanUnavailable) {
			return r.closeChange(ctx, ch.ID, "plan_invalid")
		}
		return errors.Join(err, r.closeChange(ctx, ch.ID, "plan_read_failed"))
	}
	if !r.preflight(ctx, ch) {
		return r.closeChange(ctx, ch.ID, "precheck_failed")
	}
	attempted, runErr := r.runTargets(ctx, ch.ID)
	closeErr := r.closeChange(ctx, ch.ID, "stopped")
	if attempted {
		// Refresh the evidence the change made stale.
		_, err := r.svc.queueCollection(context.WithoutCancel(ctx), ch.FabricID, ModeAll, TriggerChange, nil, nil)
		if err != nil && !errors.Is(err, ErrCollectionRunning) {
			r.log.WarnContext(ctx, "fabric collection after change not queued", slog.Int64("change_id", ch.ID), slog.Any("error", err))
		}
	}
	return errors.Join(runErr, closeErr)
}

// runTargets applies pending targets in order until one does not succeed
// or the change is cancelled. It reports whether any write was attempted.
func (r *Runner) runTargets(ctx context.Context, changeID int64) (bool, error) {
	attempted := false
	for {
		var cur Change
		if err := r.svc.db.WithContext(ctx).Select("cancel_requested").Take(&cur, changeID).Error; err != nil {
			return attempted, fmt.Errorf("fabric: read running change %d: %w", changeID, err)
		}
		if cur.CancelRequested {
			return attempted, nil
		}
		var tg ChangeTarget
		err := r.svc.db.WithContext(ctx).Where("change_id = ? AND status = ?", changeID, ChangeTargetPending).
			Order("position").Limit(1).Take(&tg).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return attempted, nil
		}
		if err != nil {
			return attempted, fmt.Errorf("fabric: next target of change %d: %w", changeID, err)
		}
		res := r.svc.db.WithContext(ctx).Model(&ChangeTarget{}).Where("id = ? AND status = ?", tg.ID, ChangeTargetPending).
			Updates(map[string]any{"status": ChangeTargetRunning, "started_at": r.svc.now()})
		if err := database.Affected(res, ErrChangeConflict); err != nil {
			return attempted, fmt.Errorf("fabric: claim target %d: %w", tg.ID, err)
		}
		o, holder := r.apply(ctx, tg)
		attempted = attempted || o.verified || o.status == ChangeTargetSucceeded || o.status == ChangeTargetUncertain
		if err := r.finishTarget(ctx, tg, o, holder); err != nil {
			return attempted, err
		}
		if o.status != ChangeTargetSucceeded {
			return attempted, nil
		}
	}
}

// apply runs one target under its device lease. It never returns an
// error. A nonempty holder keeps the device reserved until finishTarget commits.
func (r *Runner) apply(ctx context.Context, tg ChangeTarget) (outcome, string) {
	plan, err := decodePlan(tg)
	if err != nil {
		return outcome{status: ChangeTargetFailed, code: "plan_invalid"}, ""
	}
	resolved, err := r.svc.resolver.Resolve(ctx, tg.DeviceID, access.ModeWrite)
	if err != nil {
		return outcome{status: ChangeTargetFailed, code: "device_not_ready"}, ""
	}
	if resolved.Identity() != tg.AssuranceScope.Target || roleOf(resolved.Device) != sdk.RoleLeaf || !sameTarget(plan, resolved.Device, resolved.Profile) {
		return outcome{status: ChangeTargetFailed, code: "device_changed"}, ""
	}
	holder := changeTargetHolder(tg.ID)
	if err := r.leases.Acquire(ctx, tg.DeviceID, holder, 2*r.svc.cfg.DeviceTimeout+r.svc.assurance.Timeout()+5*time.Minute); err != nil {
		if errors.Is(err, access.ErrQuarantined) {
			return outcome{status: ChangeTargetFailed, code: "device_quarantined"}, ""
		}
		return outcome{status: ChangeTargetFailed, code: "device_busy"}, ""
	}
	dctx, cancel := context.WithTimeout(ctx, 2*r.svc.cfg.DeviceTimeout)
	o := outcome{status: ChangeTargetFailed, code: "source_changed"}
	err = r.withSource(dctx, tg, plan, func() error {
		o = r.write(dctx, tg, resolved, plan)
		return nil
	})
	cancel()
	if o.verified && o.status != ChangeTargetUncertain {
		o = r.postcheck(ctx, tg, resolved, o)
		if err != nil {
			o.status, o.code = ChangeTargetFailed, "source_lease_lost"
		}
	}
	return o, holder
}

func (r *Runner) postcheck(ctx context.Context, tg ChangeTarget, t access.Target, o outcome) outcome {
	if o.runtime == assurance.Pass && len(tg.AssuranceScope.Business.Bindings) > 0 {
		// Commit the known device result before waiting for slower providers.
		saved := r.svc.db.WithContext(ctx).Model(&ChangeTarget{}).Where("id = ? AND status = ? AND attempted AND NOT verified", tg.ID, ChangeTargetRunning).
			Updates(map[string]any{"verified": true, "runtime_result": o.runtime, "business_result": assurance.Unknown})
		if saved.Error != nil || saved.RowsAffected != 1 {
			o.status, o.code, o.business = ChangeTargetFailed, "checkpoint_failed", assurance.Unknown
			return o
		}
	}
	report := assurance.Report{Result: "not_checked"}
	if o.runtime == assurance.Pass {
		report = r.svc.assurance.Review(ctx, t.Device, tg.AssuranceScope.Business, tg.domain(), o.started, o.observed)
	}
	o.business = report.Result
	if o.runtime != assurance.Pass || (o.business != assurance.Pass && o.business != assurance.Skipped) {
		o.status, o.code = ChangeTargetFailed, "manual_review_required"
	}
	scope := tg.AssuranceScope
	if err := r.svc.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error { return r.svc.lockScope(tx, scope) }); err != nil {
		o.status, o.code, o.business = ChangeTargetFailed, "scope_changed", assurance.Unknown
		report = failureReport("scope_changed")
	}
	if !r.recordCheck(ctx, tg, "business", report) {
		o.status, o.code = ChangeTargetFailed, "check_not_recorded"
	}
	return o
}

// write opens the session and runs the steps of one target. A session
// that fails after the write intent, at the latest on close, is uncertain.
func (r *Runner) write(ctx context.Context, tg ChangeTarget, t access.Target, plan *review.Plan) outcome {
	o := outcome{status: ChangeTargetFailed, code: "connection_failed"}
	intent := false
	err := r.dial(ctx, t, func(ctx context.Context, c Conversation) error {
		o, intent = r.steps(ctx, c, tg, t, plan)
		return nil
	})
	if err != nil && intent {
		// A lost close acknowledgement changes the disposition, not the
		// facts already established by configuration and runtime readback.
		o.status, o.code = ChangeTargetUncertain, "close_unconfirmed"
	}
	return o
}

// steps checks the live configuration against the plan, records the write
// intent, writes and verifies by readback. It reports whether the intent
// was recorded.
func (r *Runner) steps(ctx context.Context, c Conversation, tg ChangeTarget, t access.Target, plan *review.Plan) (outcome, bool) {
	before, report := r.before(ctx, c, tg, t, plan)
	if !r.recordCheck(ctx, tg, "before", report) || report.Result != assurance.Pass {
		return outcome{status: ChangeTargetFailed, code: "precheck_failed"}, false
	}
	if err := r.intent(ctx, tg, report); err != nil {
		return outcome{status: ChangeTargetFailed, code: "intent_not_recorded"}, false
	}
	started := r.svc.now()
	o := r.send(ctx, c, tg, plan)
	o.started = started
	if o.status != ChangeTargetSucceeded {
		return o, true
	}
	after := &fabricdevice.Switch{Identity: before.Identity}
	if !readDimension(ctx, c, after, fabricdevice.DimConfig).status.Complete() {
		return outcome{status: ChangeTargetUncertain, code: "readback_failed"}, true
	}
	if review.Verify(ctx, plan, before.Config, after.Config) != nil {
		return outcome{status: ChangeTargetUncertain, code: "verification_failed"}, true
	}
	o.verified, o.observed = true, r.svc.now()
	runtime, reason := health(ctx, c, tg, before, after)
	o.runtime = runtime
	if !r.recordCheck(ctx, tg, "runtime", assurance.Report{Result: o.runtime, Evidence: []assurance.Evidence{{Source: "fabric", Result: o.runtime, Reason: reason, ObservedAt: new(r.svc.now())}}}) {
		o.runtime = assurance.Unknown
	}
	return o, true
}

// send writes the plan's commands and stores the receipts.
func (r *Runner) send(ctx context.Context, c Conversation, tg ChangeTarget, plan *review.Plan) outcome {
	script, err := access.ParseScript(strings.Join(commandTexts(plan.Script().Commands), "\n"))
	if err != nil {
		return outcome{status: ChangeTargetUncertain, code: "script_invalid"}
	}
	res, runErr := c.ExecuteScript(ctx, script)
	written := res.MayHaveWritten()
	if err := r.receipts(ctx, tg.ID, res); err != nil {
		r.log.ErrorContext(ctx, "fabric change receipts not recorded", slog.Int64("target_id", tg.ID), slog.Any("error", err))
		if written || runErr == nil {
			return outcome{status: ChangeTargetUncertain, code: "receipts_not_recorded"}
		}
		return outcome{status: ChangeTargetFailed, code: "receipts_not_recorded"}
	}
	if runErr == nil && res.Accepted != len(script) {
		return outcome{status: ChangeTargetUncertain, code: "receipts_incomplete"}
	}
	switch {
	case runErr == nil:
		return outcome{status: ChangeTargetSucceeded}
	case !written:
		return outcome{status: ChangeTargetFailed, code: access.WriteFailureCode(runErr)}
	}
	return outcome{status: ChangeTargetUncertain, code: access.WriteFailureCode(runErr)}
}

// receipts stores one receipt per attempted command even after cancellation.
func (r *Runner) receipts(ctx context.Context, targetID int64, res access.Result) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	attempts := res.Attempts
	rows := make([]Receipt, 0, len(attempts))
	for i, a := range attempts {
		out := a.Output
		if len(out) > maxReceiptOutput {
			out = strings.ToValidUTF8(out[:maxReceiptOutput], "")
		}
		rows = append(rows, Receipt{TargetID: targetID, Step: i + 1, Command: a.Command, Output: out,
			Written: a.Written, WriteUnconfirmed: a.WriteUnconfirmed, Complete: a.Complete, CreatedAt: r.svc.now()})
	}
	if len(rows) == 0 {
		return nil
	}
	stored := r.svc.db.WithContext(ctx).CreateInBatches(&rows, 500)
	if stored.Error != nil {
		return stored.Error
	}
	if stored.RowsAffected != int64(len(rows)) {
		return fmt.Errorf("fabric: stored %d of %d receipts", stored.RowsAffected, len(rows))
	}
	return nil
}

// finishTarget commits the terminal row and the lease together. A lost
// acknowledgement stops the change even if the transaction actually committed.
func (r *Runner) finishTarget(ctx context.Context, tg ChangeTarget, o outcome, holder string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if holder == "" {
		return recordTarget(r.svc.db.WithContext(ctx), tg.ID, o, r.svc.now())
	}
	result := access.OutcomeKnown
	if o.status == ChangeTargetUncertain {
		result = access.OutcomeUncertain
	}
	err := r.leases.ReleaseWithResult(ctx, tg.DeviceID, holder, result, o.code, func(tx *gorm.DB) error {
		return recordTarget(tx, tg.ID, o, r.svc.now())
	})
	if err == nil {
		return nil
	}
	// The first transaction may have committed despite the error. Both
	// fallback operations are conditional on ownership of this occurrence.
	fallback, stop := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer stop()
	if o.verified || o.status == ChangeTargetSucceeded || o.status == ChangeTargetUncertain {
		o.status, o.code = ChangeTargetUncertain, "outcome_not_recorded"
		result = access.OutcomeUncertain
	}
	releaseErr := r.leases.Release(fallback, tg.DeviceID, holder, result, o.code)
	recordErr := recordTarget(r.svc.db.WithContext(fallback), tg.ID, o, r.svc.now())
	return fmt.Errorf("fabric: settle target %d: %w", tg.ID, errors.Join(err, releaseErr, recordErr))
}

func recordTarget(db *gorm.DB, id int64, o outcome, now time.Time) error {
	if o.runtime == "" {
		o.runtime = "not_checked"
	}
	if o.business == "" {
		o.business = "not_checked"
	}
	res := db.Model(&ChangeTarget{}).Where("id = ? AND status = ?", id, ChangeTargetRunning).
		Updates(map[string]any{"status": o.status, "error_code": o.code, "verified": o.verified, "runtime_result": o.runtime, "business_result": o.business, "finished_at": now})
	return database.Affected(res, ErrChangeConflict)
}

// closeChange cancels the targets that were not reached and settles.
func (r *Runner) closeChange(ctx context.Context, id int64, code string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	now := r.svc.now()
	return r.svc.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		status := ChangeTargetCancelled
		if code == "plan_invalid" || code == "precheck_failed" {
			status = ChangeTargetFailed
		}
		if err := tx.Model(&ChangeTarget{}).Where("change_id = ? AND status = ?", id, ChangeTargetPending).
			Updates(map[string]any{"status": status, "error_code": code, "finished_at": now}).Error; err != nil {
			return fmt.Errorf("fabric: stop change targets %d: %w", id, err)
		}
		return settleChange(tx, id, now)
	})
}

// recoverChanges settles targets whose worker vanished (uncertain once
// the write intent was recorded; quarantine any lease still owned by the target),
// closes their changes and re-enqueues queued changes whose task was lost.
func (r *Runner) recoverChanges(ctx context.Context) error {
	now := r.svc.now()
	deadline := now.Add(-(2*r.svc.cfg.DeviceTimeout + r.svc.assurance.Timeout() + 6*time.Minute))
	var stale []ChangeTarget
	if err := r.svc.db.WithContext(ctx).Where("status = ? AND started_at < ?", ChangeTargetRunning, deadline).
		Find(&stale).Error; err != nil {
		return fmt.Errorf("fabric: stale change targets: %w", err)
	}
	for _, tg := range stale {
		o, err := r.lostTarget(ctx, tg)
		if err != nil {
			return err
		}
		db := r.svc.db.WithContext(ctx).Where("attempted = ? AND verified = ? AND started_at < ?", tg.Attempted, tg.Verified, deadline)
		err = recordTarget(db, tg.ID, o, now)
		if errors.Is(err, ErrChangeConflict) {
			continue // the worker or another recovery transaction advanced the target
		}
		if err != nil {
			return fmt.Errorf("fabric: recover target %d: %w", tg.ID, err)
		}
		if err := r.closeChange(ctx, tg.ChangeID, o.code); err != nil {
			return err
		}
	}
	var active []Change
	if err := r.svc.db.WithContext(ctx).Where("status IN ?", []ChangeStatus{ChangeQueued, ChangeRunning}).
		Find(&active).Error; err != nil {
		return fmt.Errorf("fabric: active changes: %w", err)
	}
	for _, ch := range active {
		switch {
		case ch.Status == ChangeRunning && ch.StartedAt != nil && now.Sub(*ch.StartedAt) > r.svc.changeBudget(ch.TargetCount)+time.Minute:
			if err := r.closeChange(ctx, ch.ID, "worker_lost"); err != nil {
				return err
			}
		case ch.Status == ChangeQueued && now.Sub(ch.UpdatedAt) > requeueAfter:
			if err := r.svc.enqueueChange(ctx, ch); err != nil {
				return err
			}
		}
	}
	return nil
}

// decodePlan verifies both the stored plan checksum and the SDK envelope.
func decodePlan(tg ChangeTarget) (*review.Plan, error) {
	p, err := review.Decode([]byte(tg.Plan), evidence.Digest(tg.PlanSHA256))
	if err != nil {
		return nil, err
	}
	d := device.Device{ID: tg.DeviceID, Name: tg.DeviceName, IP: tg.DeviceIP}
	if !sameTarget(p, d, tg.Profile) || string(p.Baseline()) != tg.ExpectedFingerprint ||
		!slices.Equal(commandTexts(p.Script().Commands), tg.Commands) || !slices.Equal(commandTexts(p.Script().Rollback), tg.Rollback) {
		return nil, change.ErrInvalid
	}
	return p, nil
}

func changeTargetHolder(id int64) string { return "fabric.change-target:" + strconv.FormatInt(id, 10) }

// The polling checkpoint means the session closed after verified readback.
// No retry may re-enter the send path, even if the worker died before polling.
func (r *Runner) lostTarget(ctx context.Context, tg ChangeTarget) (outcome, error) {
	o := outcome{status: ChangeTargetFailed, code: "worker_lost"}
	result := access.OutcomeKnown
	if tg.Verified {
		o.verified, o.runtime, o.business, o.code = true, tg.RuntimeResult, assurance.Unknown, "manual_review_required"
	} else if tg.Attempted {
		o.status, result = ChangeTargetUncertain, access.OutcomeUncertain
		// A worker may lose both terminal writes after logging readback.
		// Runtime checks only follow a successful SDK configuration verify.
		// These facts never remove quarantine or permit another send.
		var checks []Check
		if err := r.svc.db.WithContext(ctx).Select("phase", "result").
			Where("change_id = ? AND target_id = ? AND phase IN ?", tg.ChangeID, tg.ID, []string{"runtime", "business"}).
			Order("id").Find(&checks).Error; err != nil {
			return o, fmt.Errorf("fabric: recover target checks %d: %w", tg.ID, err)
		}
		for _, check := range checks {
			if check.Phase == "runtime" {
				o.verified, o.runtime = true, check.Result
			} else {
				o.business = check.Result
			}
		}
	}
	err := r.leases.Release(ctx, tg.DeviceID, changeTargetHolder(tg.ID), result, o.code)
	if err != nil && !errors.Is(err, access.ErrLeaseLost) {
		return o, fmt.Errorf("fabric: release lost target %d: %w", tg.ID, err)
	}
	return o, nil
}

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

	fabricdevice "github.com/gatework/fabric/device"
	fabricplan "github.com/gatework/fabric/plan"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/platform/database"
)

const maxReceiptOutput = 64 << 10

var errConfigurationUnreadable = errors.New("fabric: configuration not read completely")

// outcome is what happened to one change target.
type outcome struct {
	status   ChangeTargetStatus
	code     string
	verified bool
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
		attempted = attempted || o.status == ChangeTargetSucceeded || o.status == ChangeTargetUncertain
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
	if resolved.Device.IP != tg.DeviceIP || resolved.Profile != tg.Profile {
		return outcome{status: ChangeTargetFailed, code: "device_changed"}, ""
	}
	bound := planDevice(resolved.Device, resolved.Profile)
	if target := plan.Target(); target.ID != bound.ID || target.Mgmt != bound.Mgmt || target.Platform != bound.Platform {
		return outcome{status: ChangeTargetFailed, code: "plan_invalid"}, ""
	}
	holder := "fabric.change-target:" + strconv.FormatInt(tg.ID, 10)
	if err := r.leases.Acquire(ctx, tg.DeviceID, holder, r.svc.cfg.DeviceTimeout+5*time.Minute); err != nil {
		if errors.Is(err, access.ErrQuarantined) {
			return outcome{status: ChangeTargetFailed, code: "device_quarantined"}, ""
		}
		return outcome{status: ChangeTargetFailed, code: "device_busy"}, ""
	}
	dctx, cancel := context.WithTimeout(ctx, r.svc.cfg.DeviceTimeout)
	o := r.write(dctx, tg, resolved, plan)
	cancel()
	return o, holder
}

// write opens the session and runs the steps of one target. A session
// that fails after the write intent, at the latest on close, is uncertain.
func (r *Runner) write(ctx context.Context, tg ChangeTarget, t access.Target, plan *change.Plan[*fabricdevice.Config]) outcome {
	o := outcome{status: ChangeTargetFailed, code: "connection_failed"}
	intent := false
	err := r.dial(ctx, t, func(ctx context.Context, c Conversation) error {
		o, intent = r.steps(ctx, c, tg, plan)
		return nil
	})
	if err != nil && intent {
		return outcome{status: ChangeTargetUncertain, code: "close_unconfirmed"}
	}
	return o
}

// steps checks the live configuration against the plan, records the write
// intent, writes and verifies by readback. It reports whether the intent
// was recorded.
func (r *Runner) steps(ctx context.Context, c Conversation, tg ChangeTarget, plan *change.Plan[*fabricdevice.Config]) (outcome, bool) {
	before, err := readConfiguration(ctx, c)
	if err != nil {
		return outcome{status: ChangeTargetFailed, code: "configuration_unreadable"}, false
	}
	ready, err := plan.Precheck(before)
	if err != nil || ready != change.Ready {
		return outcome{status: ChangeTargetFailed, code: "configuration_drift"}, false
	}
	expected, err := simulatedPlan(plan, before)
	if err != nil {
		return outcome{status: ChangeTargetFailed, code: "plan_invalid"}, false
	}
	db := r.svc.db.WithContext(ctx)
	held := db.Model(&access.Lease{}).Select("device_id").Where("holder = ? AND state = ? AND expires_at > ?", "fabric.change-target:"+strconv.FormatInt(tg.ID, 10), access.LeaseHeld, r.svc.now())
	if !r.svc.cfg.ChangesEnabled {
		return outcome{status: ChangeTargetFailed, code: "changes_disabled"}, false
	}
	active := db.Model(&Change{}).Select("id").Where("status = ? AND NOT cancel_requested AND approved_by IS NOT NULL AND window_start <= ? AND window_end > ?", ChangeRunning, r.svc.now(), r.svc.now())
	intent := db.Model(&ChangeTarget{}).Where("id = ? AND status = ? AND NOT attempted AND device_id IN (?) AND change_id IN (?)", tg.ID, ChangeTargetRunning, held, active).Update("attempted", true)
	if intent.Error != nil || intent.RowsAffected != 1 {
		return outcome{status: ChangeTargetFailed, code: "intent_not_recorded"}, false
	}
	o := r.send(ctx, c, tg, plan)
	if o.status != ChangeTargetSucceeded {
		return o, true
	}
	after, err := readConfiguration(ctx, c)
	if err != nil {
		return outcome{status: ChangeTargetUncertain, code: "readback_failed"}, true
	}
	if fabricplan.Untouched(expected, after, nil) != nil {
		return outcome{status: ChangeTargetUncertain, code: "verification_failed"}, true
	}
	return outcome{status: ChangeTargetSucceeded, verified: true}, true
}

// send writes the plan's commands and stores the receipts.
func (r *Runner) send(ctx context.Context, c Conversation, tg ChangeTarget, plan *change.Plan[*fabricdevice.Config]) outcome {
	script, err := access.ParseScript(strings.Join(commandTexts(plan.Commands()), "\n"))
	if err != nil {
		return outcome{status: ChangeTargetUncertain, code: "script_invalid"}
	}
	res, runErr := c.Execute(ctx, script)
	written, err := r.receipts(ctx, tg.ID, res)
	if err != nil {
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
		return outcome{status: ChangeTargetFailed, code: errorCode(runErr)}
	}
	return outcome{status: ChangeTargetUncertain, code: errorCode(runErr)}
}

// receipts stores one receipt per attempted command and reports whether
// any byte reached the device. It outlives the task context.
func (r *Runner) receipts(ctx context.Context, targetID int64, res access.Result) (bool, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	attempts := res.Attempts
	rows := make([]Receipt, 0, len(attempts))
	written := false
	for i, a := range attempts {
		out := a.Output
		if len(out) > maxReceiptOutput {
			out = strings.ToValidUTF8(out[:maxReceiptOutput], "")
		}
		written = written || a.Written > 0 || a.WriteUnconfirmed
		rows = append(rows, Receipt{TargetID: targetID, Step: i + 1, Command: a.Command, Output: out,
			Written: a.Written, WriteUnconfirmed: a.WriteUnconfirmed, Complete: a.Complete, CreatedAt: r.svc.now()})
	}
	if len(rows) == 0 {
		return written, nil
	}
	stored := r.svc.db.WithContext(ctx).CreateInBatches(&rows, 500)
	if stored.Error != nil {
		return written, stored.Error
	}
	if stored.RowsAffected != int64(len(rows)) {
		return written, fmt.Errorf("fabric: stored %d of %d receipts", stored.RowsAffected, len(rows))
	}
	return written, nil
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
	if o.status == ChangeTargetSucceeded || o.status == ChangeTargetUncertain {
		o = outcome{status: ChangeTargetUncertain, code: "outcome_not_recorded"}
		result = access.OutcomeUncertain
	}
	releaseErr := r.leases.Release(fallback, tg.DeviceID, holder, result, o.code)
	recordErr := recordTarget(r.svc.db.WithContext(fallback), tg.ID, o, r.svc.now())
	return fmt.Errorf("fabric: settle target %d: %w", tg.ID, errors.Join(err, releaseErr, recordErr))
}

func recordTarget(db *gorm.DB, id int64, o outcome, now time.Time) error {
	res := db.Model(&ChangeTarget{}).Where("id = ? AND status = ?", id, ChangeTargetRunning).
		Updates(map[string]any{"status": o.status, "error_code": o.code, "verified": o.verified, "finished_at": now})
	return database.Affected(res, ErrChangeConflict)
}

// closeChange cancels the targets that were not reached and settles.
func (r *Runner) closeChange(ctx context.Context, id int64, code string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	now := r.svc.now()
	return r.svc.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&ChangeTarget{}).Where("change_id = ? AND status = ?", id, ChangeTargetPending).
			Updates(map[string]any{"status": ChangeTargetCancelled, "error_code": code, "finished_at": now}).Error; err != nil {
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
	deadline := now.Add(-(r.svc.cfg.DeviceTimeout + 6*time.Minute))
	var stale []ChangeTarget
	if err := r.svc.db.WithContext(ctx).Where("status = ? AND started_at < ?", ChangeTargetRunning, deadline).
		Find(&stale).Error; err != nil {
		return fmt.Errorf("fabric: stale change targets: %w", err)
	}
	for _, tg := range stale {
		o := outcome{status: ChangeTargetFailed, code: "worker_lost"}
		if tg.Attempted {
			o.status = ChangeTargetUncertain
			holder := "fabric.change-target:" + strconv.FormatInt(tg.ID, 10)
			if err := r.leases.Release(ctx, tg.DeviceID, holder, access.OutcomeUncertain, o.code); err != nil && !errors.Is(err, access.ErrLeaseLost) {
				return fmt.Errorf("fabric: quarantine lost target %d: %w", tg.ID, err)
			}
		}
		db := r.svc.db.WithContext(ctx).Where("attempted = ? AND started_at < ?", tg.Attempted, deadline)
		err := recordTarget(db, tg.ID, o, now)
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
func decodePlan(tg ChangeTarget) (*change.Plan[*fabricdevice.Config], error) {
	body := []byte(tg.Plan)
	if tg.PlanSHA256 != string(evidence.DigestOf(body)) {
		return nil, change.ErrInvalid
	}
	codec, err := fabricplan.Codec(nxos.Renderer{})
	if err != nil {
		return nil, err
	}
	p, err := codec.Decode(body)
	if err != nil {
		return nil, err
	}
	if p.Inverted() || string(p.Baseline()) != tg.ExpectedFingerprint ||
		!slices.Equal(commandTexts(p.Commands()), tg.Commands) || !slices.Equal(commandTexts(p.Script().Rollback), tg.Rollback) {
		return nil, change.ErrInvalid
	}
	return p, nil
}

// simulatedPlan proves the stored script still renders the typed operations,
// and compares readback against the entire simulated configuration.
func simulatedPlan(p *change.Plan[*fabricdevice.Config], before *fabricdevice.Config) (*fabricdevice.Config, error) {
	cs, ok := fabricplan.ChangesetOf(p)
	if !ok {
		return nil, change.ErrInvalid
	}
	rendered, err := cs.Render(before)
	if err != nil {
		return nil, err
	}
	approved := p.Script()
	if !slices.Equal(rendered.Commands, approved.Commands) || !slices.Equal(rendered.Rollback, approved.Rollback) {
		return nil, change.ErrInvalid
	}
	ops := cs.Ops()
	if err := fabricplan.Safe(before, ops); err != nil {
		return nil, err
	}
	return fabricplan.Simulate(before, ops)
}

// readConfiguration obtains current typed NX-OS configuration evidence.
func readConfiguration(ctx context.Context, s Conversation) (*fabricdevice.Config, error) {
	var sw fabricdevice.Switch
	o := readDimension(ctx, s, &sw, fabricdevice.DimConfig)
	if !o.status.Complete() || sw.Config == nil {
		return nil, errConfigurationUnreadable
	}
	return sw.Config, nil
}

func errorCode(err error) string {
	if ce, ok := errors.AsType[*failure.Error](err); ok && ce.Code != "" {
		return string(ce.Code)
	}
	if errors.Is(err, context.Canceled) {
		return "cancelled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	return "execution_failed"
}

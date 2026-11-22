package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/hibiken/asynq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/netops/failure"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/platform/task"
)

// Task types.
const (
	TypeStart   = "deploy:start"   // a scheduled deployment becomes due
	TypeTarget  = "deploy:target"  // push one target's script
	TypeRecover = "deploy:recover" // settle targets whose worker vanished
)

const maxTargetOutput = 4 << 20

// Leaser grants device leases.
type Leaser interface {
	Acquire(ctx context.Context, deviceID int64, holder string, ttl time.Duration) error
	Release(ctx context.Context, deviceID int64, holder string, outcome access.Outcome, reason string) error
}

// Session runs a script on a connected device. *connector.Device
// implements it; tests substitute fakes.
type Session interface {
	ExecuteScript(ctx context.Context, script access.Script) (access.Result, error)
	Close() error
}

// Dialer opens a session to a resolved target.
type Dialer func(ctx context.Context, t access.Target) (Session, error)

// Runner executes deployment tasks in the worker.
type Runner struct {
	checks map[string]CheckOperation
	svc    *Service
	leases Leaser
	dial   Dialer
	log    *slog.Logger
}

// NewRunner returns the task runner. dial opens device sessions.
func NewRunner(svc *Service, leases Leaser, dial Dialer, log *slog.Logger, checks ...map[string]CheckOperation) *Runner {
	r := &Runner{svc: svc, leases: leases, dial: dial, log: log}
	if len(checks) > 0 {
		r.checks = checks[0]
	}
	return r
}

// Register mounts the task handlers.
func (r *Runner) Register(mux *asynq.ServeMux) {
	mux.HandleFunc(TypeStart, r.start)
	mux.HandleFunc(TypeTarget, r.target)
	mux.HandleFunc(TypeRecover, r.recover)
}

// Schedule returns the periodic recovery entry.
func (r *Runner) Schedule() *asynq.PeriodicTaskConfig {
	return &asynq.PeriodicTaskConfig{
		Cronspec: "@every 1m",
		Task:     asynq.NewTask(TypeRecover, nil),
		Opts:     []asynq.Option{asynq.Queue(task.QueueLow), asynq.MaxRetry(0), asynq.Unique(50 * time.Second)},
	}
}

type startPayload struct {
	DeploymentID int64 `json:"deploymentId"`
	Version      int64 `json:"version"`
}

type targetPayload struct {
	TargetID int64 `json:"targetId"`
}

// schedule queues the start of a scheduled deployment for its time. Edits
// bump the version, which makes earlier start tasks no-ops.
func (s *Service) schedule(ctx context.Context, d Deployment) error {
	if d.Status != StatusScheduled || d.ScheduledAt == nil || d.ApprovedBy == nil {
		return nil
	}
	b, err := json.Marshal(startPayload{DeploymentID: d.ID, Version: d.Version})
	if err != nil {
		return fmt.Errorf("deploy: encode start: %w", err)
	}
	_, err = s.tasks.EnqueueContext(ctx, asynq.NewTask(TypeStart, b),
		asynq.ProcessAt(*d.ScheduledAt), asynq.Queue(task.QueueCritical), asynq.MaxRetry(3),
		asynq.TaskID(fmt.Sprintf("deploy-start-%d-v%d", d.ID, d.Version)))
	if err != nil && !errors.Is(err, asynq.ErrTaskIDConflict) {
		return fmt.Errorf("deploy: schedule %d: %w", d.ID, err)
	}
	return nil
}

// enqueueTargets queues every pending target. Task IDs collapse duplicates
// while a task exists; the claim in the handler covers the rest.
func (s *Service) enqueueTargets(ctx context.Context, deploymentID int64) error {
	var ids []int64
	if err := s.db.WithContext(ctx).Model(&Target{}).Where("deployment_id = ? AND status = ?", deploymentID, TargetPending).
		Order("id").Pluck("id", &ids).Error; err != nil {
		return fmt.Errorf("deploy: pending targets %d: %w", deploymentID, err)
	}
	for _, id := range ids {
		b, err := json.Marshal(targetPayload{TargetID: id})
		if err != nil {
			return fmt.Errorf("deploy: encode target: %w", err)
		}
		_, err = s.tasks.EnqueueContext(ctx, asynq.NewTask(TypeTarget, b),
			asynq.Queue(task.QueueCritical), asynq.MaxRetry(0), asynq.TaskID(targetTaskID(id)),
			asynq.Timeout(s.cfg.TargetTimeout))
		if err != nil && !errors.Is(err, asynq.ErrTaskIDConflict) {
			return fmt.Errorf("deploy: enqueue target %d: %w", id, err)
		}
	}
	return nil
}

func (r *Runner) start(ctx context.Context, t *asynq.Task) error {
	var p startPayload
	if err := json.Unmarshal(t.Payload(), &p); err != nil {
		return fmt.Errorf("deploy: decode start: %w: %w", err, asynq.SkipRetry)
	}
	res := r.svc.db.WithContext(ctx).Model(&Deployment{}).
		Where("id = ? AND version = ? AND status = ? AND NOT cancel_requested", p.DeploymentID, p.Version, StatusScheduled).
		Where("approved_by IS NOT NULL AND window_start <= ? AND window_end > ?", r.svc.now(), r.svc.now()).
		Updates(map[string]any{"status": StatusQueued, "version": gorm.Expr("version + 1"), "updated_at": r.svc.now()})
	if res.Error != nil {
		return fmt.Errorf("deploy: start %d: %w", p.DeploymentID, res.Error)
	}
	if res.RowsAffected == 0 {
		return nil // edited, cancelled or executed by hand since it was scheduled
	}
	return r.svc.enqueueTargets(ctx, p.DeploymentID)
}

// target pushes one target's script. The order of durable records is what
// makes it safe: the claim, then the lease, then the write intent, then the
// write. A failure after the write intent is uncertain and quarantines the
// device; nothing is ever replayed.
func (r *Runner) target(ctx context.Context, t *asynq.Task) error {
	var p targetPayload
	if err := json.Unmarshal(t.Payload(), &p); err != nil {
		return fmt.Errorf("deploy: decode target: %w: %w", err, asynq.SkipRetry)
	}
	tg, ok, err := r.claim(ctx, p.TargetID)
	if err != nil || !ok {
		return err
	}
	status, code, output := r.push(ctx, tg)
	return r.finish(ctx, tg, status, code, output)
}

// claim moves a pending target of a live deployment to running.
func (r *Runner) claim(ctx context.Context, id int64) (Target, bool, error) {
	var tg Target
	claimed := false
	err := r.svc.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// Serialize lifecycle changes on the deployment before touching targets.
		// Cancel and finish acquire rows in this same order.
		var d Deployment
		err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("id").
			Where("id = (?) AND status IN ? AND NOT cancel_requested",
				tx.Model(&Target{}).Select("deployment_id").Where("id = ?", id), []Status{StatusQueued, StatusRunning}).
			Take(&d).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("deploy: lock deployment for target %d: %w", id, err)
		}
		res := tx.Model(&Target{}).Where("id = ? AND status = ?", id, TargetPending).
			Updates(map[string]any{"status": TargetRunning, "started_at": r.svc.now()})
		if res.Error != nil {
			return fmt.Errorf("deploy: claim target %d: %w", id, res.Error)
		}
		if res.RowsAffected == 0 {
			return nil
		}
		claimed = true
		if err := tx.Take(&tg, id).Error; err != nil {
			return fmt.Errorf("deploy: load target %d: %w", id, err)
		}
		return tx.Model(&Deployment{}).Where("id = ? AND status = ?", tg.DeploymentID, StatusQueued).
			Updates(map[string]any{"status": StatusRunning, "started_at": r.svc.now()}).Error
	})
	return tg, claimed, err
}

// push runs the script and returns the target's outcome. It never returns
// an error: every failure is an outcome to record.
func (r *Runner) push(ctx context.Context, tg Target) (TargetStatus, string, string) {
	if !r.svc.cfg.Enabled {
		return TargetFailed, "deploy_disabled", ""
	}
	resolved, err := r.svc.resolver.Resolve(ctx, tg.DeviceID, access.ModeWrite)
	if err != nil {
		return TargetFailed, "device_not_ready", ""
	}
	if resolved.Device.IP != tg.DeviceIP || resolved.Profile != tg.Profile {
		return TargetFailed, "device_changed", ""
	}
	script, err := access.ParseScript(tg.Script)
	if err != nil {
		return TargetFailed, "script_invalid", ""
	}
	holder := "deploy.target:" + strconv.FormatInt(tg.ID, 10)
	if err := r.leases.Acquire(ctx, tg.DeviceID, holder, r.svc.cfg.TargetTimeout+5*time.Minute); err != nil {
		if errors.Is(err, access.ErrQuarantined) {
			return TargetFailed, "device_quarantined", ""
		}
		return TargetFailed, "device_busy", ""
	}

	status, code, output := r.write(ctx, tg, resolved, script, holder)
	outcome := access.OutcomeKnown
	if status == TargetUncertain {
		outcome = access.OutcomeUncertain
	}
	if err := r.leases.Release(ctx, tg.DeviceID, holder, outcome, code); err != nil {
		r.log.ErrorContext(ctx, "deploy lease release failed", slog.Int64("target_id", tg.ID), slog.Any("error", err))
		if status == TargetSucceeded {
			// The sweep took the lease, so the device is quarantined
			// already; report the target the same way.
			return TargetUncertain, "lease_lost", output
		}
	}
	return status, code, output
}

// write opens the session, records the write intent and runs the script.
func (r *Runner) write(ctx context.Context, tg Target, resolved access.Target, script access.Script, holder string) (TargetStatus, string, string) {
	sess, err := r.dial(ctx, resolved)
	if err != nil {
		return TargetFailed, "connection_failed", ""
	}
	op, err := r.checkManaged(ctx, tg, sess, script)
	if err != nil || op.Satisfied {
		closeErr := sess.Close()
		if err != nil {
			return TargetFailed, "precondition_failed", ""
		}
		if closeErr != nil {
			return TargetFailed, "close_failed", ""
		}
		return TargetSucceeded, "already_satisfied", ""
	}
	db := r.svc.db.WithContext(ctx)
	held := db.Model(&access.Lease{}).Select("device_id").
		Where("device_id = ? AND holder = ? AND state = ? AND expires_at > ?", tg.DeviceID, holder, access.LeaseHeld, r.svc.now())
	intent := db.Model(&Target{}).
		Where("id = ? AND status = ? AND NOT attempted AND device_id IN (?)", tg.ID, TargetRunning, held).
		Where("deployment_id IN (?)", db.Model(&Deployment{}).Select("id").Where("risk = 'standard' OR (approved_by IS NOT NULL AND ((risk = 'normal' AND window_start IS NULL) OR (window_start <= ? AND window_end > ?)))", r.svc.now(), r.svc.now())).
		Update("attempted", true)
	if intent.Error != nil || intent.RowsAffected != 1 {
		closeErr := sess.Close()
		r.log.ErrorContext(ctx, "deploy write intent not recorded", slog.Int64("target_id", tg.ID),
			slog.Any("error", intent.Error), slog.Any("close_error", closeErr))
		return TargetFailed, "intent_not_recorded", ""
	}
	res, runErr := op.Write(ctx, script)
	verifyFailed := runErr == nil && op.Verify != nil && op.Verify(ctx) != nil
	closeErr := sess.Close()
	output, receiptErr := r.receipts(ctx, tg.ID, res)
	if receiptErr != nil {
		r.log.ErrorContext(ctx, "deploy receipts not recorded", slog.Int64("target_id", tg.ID), slog.Any("error", receiptErr))
		if anyWritten(res) || runErr == nil {
			return TargetUncertain, "receipts_not_recorded", output
		}
		return TargetFailed, "receipts_not_recorded", output
	}

	switch {
	case verifyFailed:
		return TargetUncertain, "verification_failed", output
	case runErr == nil && res.Accepted != len(script):
		return TargetUncertain, "receipts_incomplete", output
	case runErr == nil && closeErr == nil:
		return TargetSucceeded, "", output
	case runErr == nil:
		return TargetUncertain, "close_unconfirmed", output
	case !anyWritten(res):
		return TargetFailed, errorCode(runErr), output
	default:
		return TargetUncertain, errorCode(runErr), output
	}
}

// receipts stores one receipt per attempted command and returns the joined
// output. It runs after the context may have ended, so it uses its own.
func (r *Runner) receipts(ctx context.Context, targetID int64, res access.Result) (string, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	attempts := res.Attempts
	rows := make([]Receipt, 0, len(attempts))
	var out strings.Builder
	for i, a := range attempts {
		raw := a.Output
		text := a.Command
		rows = append(rows, Receipt{TargetID: targetID, Step: i + 1, Command: text, Output: raw, Written: a.Written, WriteUnconfirmed: a.WriteUnconfirmed, Complete: a.Complete})
		if out.Len() < maxTargetOutput {
			out.WriteString(raw)
		}
	}
	s := out.String()
	if len(s) > maxTargetOutput {
		s = strings.ToValidUTF8(s[:maxTargetOutput], "")
	}
	if len(rows) == 0 {
		return s, nil
	}
	err := r.svc.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		stored := tx.CreateInBatches(&rows, 500)
		if stored.Error != nil {
			return stored.Error
		}
		if stored.RowsAffected != int64(len(rows)) {
			return fmt.Errorf("deploy: stored %d of %d receipts", stored.RowsAffected, len(rows))
		}
		// A prompt can also belong to a rejected command or a driver hook.
		// Only accepted script commands advance operator-visible progress.
		return tx.Model(&Target{}).Where("id = ?", targetID).Update("completed_steps", res.Accepted).Error
	})
	return s, err
}

// finish records the target's outcome and settles its deployment.
func (r *Runner) finish(ctx context.Context, tg Target, status TargetStatus, code, output string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	now := r.svc.now()
	return r.svc.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if _, err := r.svc.load(tx.Clauses(clause.Locking{Strength: "UPDATE"}), tg.DeploymentID); err != nil {
			return err
		}
		q := tx.Model(&Target{}).Where("id = ? AND status = ?", tg.ID, TargetRunning)
		if code == "worker_lost" {
			// The worker may have recorded intent since the recovery scan.
			q = q.Where("attempted = ?", tg.Attempted)
		}
		err := q.Updates(map[string]any{
			"status": status, "error_code": code, "output": output, "finished_at": now,
		}).Error
		if err != nil {
			return fmt.Errorf("deploy: finish target %d: %w", tg.ID, err)
		}
		return settle(tx, tg.DeploymentID, now)
	})
}

// recover settles targets left running past their deadline: the worker
// that held them vanished, so whatever they wrote is unknown. The lease
// sweep quarantines their devices.
func (r *Runner) recover(ctx context.Context, _ *asynq.Task) error {
	if err := r.recoverSchedules(ctx); err != nil {
		return err
	}
	deadline := r.svc.now().Add(-(r.svc.cfg.TargetTimeout + 6*time.Minute))
	var stale []Target
	if err := r.svc.db.WithContext(ctx).Where("status = ? AND started_at < ?", TargetRunning, deadline).Find(&stale).Error; err != nil {
		return fmt.Errorf("deploy: find stale targets: %w", err)
	}
	for _, tg := range stale {
		status, code := TargetFailed, "worker_lost"
		if tg.Attempted {
			status, code = TargetUncertain, "worker_lost"
		}
		if err := r.finish(ctx, tg, status, code, tg.Output); err != nil {
			return err
		}
	}
	// Re-enqueue targets of live deployments whose task was lost before it
	// reached Redis.
	var live []int64
	if err := r.svc.db.WithContext(ctx).Model(&Deployment{}).
		Where("status IN ? AND NOT cancel_requested AND updated_at < ?", []Status{StatusQueued, StatusRunning}, r.svc.now().Add(-time.Minute)).
		Pluck("id", &live).Error; err != nil {
		return fmt.Errorf("deploy: live deployments: %w", err)
	}
	for _, id := range live {
		if err := r.svc.enqueueTargets(ctx, id); err != nil {
			return err
		}
	}
	return nil
}

// settle recomputes a deployment's counts and, once no target is pending
// or running, its final status.
func settle(tx *gorm.DB, id int64, now time.Time) error {
	var rows []struct {
		Status TargetStatus
		N      int
	}
	if err := tx.Model(&Target{}).Select("status, count(*) AS n").Where("deployment_id = ?", id).
		Group("status").Scan(&rows).Error; err != nil {
		return fmt.Errorf("deploy: count targets %d: %w", id, err)
	}
	c := map[TargetStatus]int{}
	total := 0
	for _, r := range rows {
		c[r.Status] = r.N
		total += r.N
	}
	update := map[string]any{
		"succeeded_count": c[TargetSucceeded], "failed_count": c[TargetFailed],
		"uncertain_count": c[TargetUncertain], "cancelled_count": c[TargetCancelled], "updated_at": now,
	}
	if c[TargetPending]+c[TargetRunning] == 0 && total > 0 {
		update["status"] = finalStatus(c, total)
		update["finished_at"] = now
	}
	if err := tx.Model(&Deployment{}).Where("id = ?", id).Updates(update).Error; err != nil {
		return fmt.Errorf("deploy: settle %d: %w", id, err)
	}
	return nil
}

func finalStatus(c map[TargetStatus]int, total int) Status {
	switch {
	case c[TargetUncertain] > 0:
		return StatusUncertain
	case c[TargetSucceeded] == total:
		return StatusSucceeded
	case c[TargetCancelled] == total:
		return StatusCancelled
	case c[TargetSucceeded] > 0:
		return StatusPartiallyFailed
	}
	return StatusFailed
}

func anyWritten(res access.Result) bool {
	for _, a := range res.Attempts {
		if a.Written > 0 || a.WriteUnconfirmed {
			return true
		}
	}
	return false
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

func targetTaskID(id int64) string { return "deploy-target-" + strconv.FormatInt(id, 10) }

// ConnectorDialer opens real device sessions through net-connector.
func ConnectorDialer() Dialer {
	return func(ctx context.Context, t access.Target) (Session, error) {
		d, err := access.Open(ctx, t)
		if err != nil {
			// Return a nil interface, not a nil *connector.Device in one.
			return nil, err
		}
		return d, nil
	}
}

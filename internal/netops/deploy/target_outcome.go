package deploy

import (
	"context"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/motor/internal/netops/access"
)

// finishHeld makes the device available only when the terminal target and its
// deployment counts have committed. A database error after a possible write
// leaves the device quarantined, including when the commit acknowledgement was lost.
func (r *Runner) finishHeld(ctx context.Context, tg Target, holder string, status TargetStatus, code, output string) error {
	outcome := access.OutcomeKnown
	if status == TargetUncertain {
		outcome = access.OutcomeUncertain
	}
	err := r.leases.ReleaseWithResult(ctx, tg.DeviceID, holder, outcome, code, func(tx *gorm.DB) error {
		return r.recordTarget(tx, tg, status, code, output)
	})
	if err == nil {
		return nil
	}
	if status == TargetUncertain || (status == TargetSucceeded && code != "already_satisfied") {
		status, code, outcome = TargetUncertain, "outcome_not_recorded", access.OutcomeUncertain
	}
	releaseErr := r.leases.Release(ctx, tg.DeviceID, holder, outcome, code)
	recordErr := r.finish(ctx, tg, status, code, output)
	if errors.Is(err, access.ErrLeaseLost) && errors.Is(releaseErr, access.ErrLeaseLost) && recordErr == nil {
		// The sweep already quarantined this occurrence.
		return nil
	}
	return fmt.Errorf("deploy: settle leased target %d: %w", tg.ID, errors.Join(err, releaseErr, recordErr))
}

// finish records an unleased target outcome or a recovery result.
func (r *Runner) finish(ctx context.Context, tg Target, status TargetStatus, code, output string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	return r.svc.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error { return r.recordTarget(tx, tg, status, code, output) })
}

func (r *Runner) recordTarget(tx *gorm.DB, tg Target, status TargetStatus, code, output string) error {
	if _, err := r.svc.load(tx.Clauses(clause.Locking{Strength: "UPDATE"}), tg.DeploymentID); err != nil {
		return err
	}
	q := tx.Model(&Target{}).Where("id = ? AND status = ?", tg.ID, TargetRunning)
	if code == "worker_lost" {
		q = q.Where("attempted = ?", tg.Attempted)
	}
	now := r.svc.now()
	res := q.Updates(map[string]any{"status": status, "error_code": code, "output": output, "finished_at": now})
	if res.Error != nil {
		return fmt.Errorf("deploy: finish target %d: %w", tg.ID, res.Error)
	}
	if res.RowsAffected == 0 {
		// Cancellation may settle an unattempted target while its session opens.
		// Recovery may also have observed an earlier attempted flag.
		if code == "worker_lost" {
			return nil
		}
		var current Target
		if err := tx.Select("status,attempted").Take(&current, tg.ID).Error; err != nil {
			return fmt.Errorf("deploy: target state: %w", err)
		}
		if current.Status == TargetCancelled && !current.Attempted && status == TargetFailed {
			return nil
		}
		return ErrConflict
	}
	return settle(tx, tg.DeploymentID, now)
}

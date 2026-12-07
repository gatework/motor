package deploy

import (
	"context"
	"fmt"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// RetryCandidate returns the reviewed target only if its original run ended
// before any write. The domain revalidates its source before creating a new draft.
func (s *Service) RetryCandidate(ctx context.Context, actor, id, version int64) (Detail, error) {
	d, err := s.Get(ctx, id)
	if err != nil {
		return Detail{}, err
	}
	if d.TemplateID != string(ManagedFiremonPolicy) || d.CreatedBy != actor {
		return Detail{}, ErrNotFound
	}
	if d.Version != version {
		return Detail{}, ErrConflict
	}
	if d.Status != StatusFailed || len(d.Targets) != 1 {
		return Detail{}, ErrNothingToRetry
	}
	t := d.Targets[0]
	if t.Managed == nil || t.Status != TargetFailed || t.Attempted || t.CompletedSteps != 0 {
		return Detail{}, ErrNothingToRetry
	}
	var receipts int64
	if err := s.db.WithContext(ctx).Model(&Receipt{}).Where("target_id = ? AND (written > 0 OR write_unconfirmed OR complete)", t.ID).Count(&receipts).Error; err != nil {
		return Detail{}, fmt.Errorf("deploy: verify retry receipts: %w", err)
	}
	if receipts != 0 {
		return Detail{}, ErrNothingToRetry
	}
	return d, nil
}

// ConfirmRecordedChange certifies a previously uncertain managed target only
// when a domain check finds post-execution observations. Quarantine release
// remains a separate operator decision in the access service.
func (s *Service) ConfirmRecordedChange(ctx context.Context, actor, id, version int64, verify func(*gorm.DB, ManagedPlan, time.Time) (int64, error)) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		order, err := s.load(tx.Clauses(clause.Locking{Strength: "UPDATE"}), id)
		if err != nil {
			return err
		}
		if order.TemplateID != string(ManagedFiremonPolicy) {
			return ErrNotFound
		}
		if order.Version != version || order.Status != StatusUncertain || order.TargetCount != 1 {
			return ErrConflict
		}
		var t Target
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&t, "deployment_id = ?", id).Error; err != nil {
			return err
		}
		if t.Managed == nil || t.Managed.Kind != ManagedFiremonPolicy || t.Status != TargetUncertain || t.FinishedAt == nil {
			return ErrConflict
		}
		snapshot, err := verify(tx, *t.Managed, *t.FinishedAt)
		if err != nil {
			return err
		}
		if err := tx.Model(&t).Updates(map[string]any{"status": TargetSucceeded, "error_code": "verified_by_capture"}).Error; err != nil {
			return err
		}
		if err := tx.Model(&order).Update("version", gorm.Expr("version+1")).Error; err != nil {
			return err
		}
		if err := addEvent(tx, id, &actor, "reconcile", fmt.Sprintf("采集快照 #%d 与批准的预期配置相符", snapshot)); err != nil {
			return err
		}
		return settle(tx, id, s.now())
	})
}

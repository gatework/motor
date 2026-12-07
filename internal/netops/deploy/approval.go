package deploy

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/httpx"
)

var (
	errApprovalRequired = apperr.New(apperr.KindConflict, "deploy.approval_required", "脚本下发需要独立审批，并在批准的变更窗口内执行")
	errSelfApproval     = apperr.New(apperr.KindForbidden, "deploy.self_approval", "审批人须与创建人及最近编辑人不同")
	errWindow           = apperr.New(apperr.KindInvalid, "deploy.invalid_window", "变更窗口无效或未覆盖计划执行时间")
)

// Approval binds a review to the exact draft revision and execution window.
type Approval struct {
	Comment     string    `json:"comment" binding:"max=1000"`
	Version     int64     `json:"version" binding:"required,gt=0"`
	WindowStart time.Time `json:"windowStart"`
	WindowEnd   time.Time `json:"windowEnd"`
}

func (d Deployment) inWindow(now time.Time) bool {
	if d.Risk == "standard" {
		return true
	}
	if d.Risk == "normal" && d.WindowStart == nil && d.WindowEnd == nil {
		return d.ApprovedBy != nil
	}
	return d.ApprovedBy != nil && d.WindowStart != nil && d.WindowEnd != nil && !now.Before(*d.WindowStart) && now.Before(*d.WindowEnd)
}

// Approve authorizes this revision. An edit clears approval before the revised
// targets can be scheduled.
func (s *Service) Approve(ctx context.Context, actor, id int64, in Approval) (Deployment, error) {
	var d Deployment
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		cur, err := s.load(tx.Clauses(clause.Locking{Strength: "UPDATE"}), id)
		if err != nil {
			return err
		}
		if !cur.Editable() {
			return ErrNotEditable
		}
		if cur.Version != in.Version {
			return ErrConflict
		}
		if !cur.independentReviewer(actor) {
			return errSelfApproval
		}
		unbounded := cur.Risk == "normal" && in.WindowStart.IsZero() && in.WindowEnd.IsZero()
		if cur.Risk == "standard" {
			return ErrNotEditable.WithMessage("标准任务可直接确认执行")
		}
		if !unbounded && (in.WindowStart.IsZero() || !in.WindowEnd.After(in.WindowStart) || !in.WindowEnd.After(s.now())) {
			return errWindow
		}
		if at := cur.ScheduledAt; at != nil && (at.Before(in.WindowStart) || !at.Before(in.WindowEnd)) {
			return errWindow
		}
		var start, end *time.Time
		window := ""
		if !unbounded {
			start, end = &in.WindowStart, &in.WindowEnd
			window = start.UTC().Format(time.RFC3339) + " / " + end.UTC().Format(time.RFC3339)
		}
		res := tx.Model(&cur).Updates(map[string]any{"approved_by": actor, "window_start": start, "window_end": end, "version": gorm.Expr("version + 1"), "updated_at": s.now()})
		if err := database.Affected(res, ErrConflict); err != nil {
			return err
		}
		if comment := strings.TrimSpace(in.Comment); comment != "" {
			window = strings.TrimSpace(window + "\n" + comment)
		}
		if err := addEvent(tx, id, &actor, "approve", window); err != nil {
			return err
		}
		d, err = s.load(tx, id)
		return err
	})
	if err != nil {
		return Deployment{}, err
	}
	if err := s.schedule(ctx, d); err != nil {
		return Deployment{}, err
	}
	return d, nil
}

func (d Deployment) independentReviewer(actor int64) bool {
	return actor != d.CreatedBy && (d.UpdatedBy == nil || actor != *d.UpdatedBy)
}

// Return closes an unapproved proposal at the reviewed revision. A new
// submission may refer to this terminal order, preserving the review trail.
func (s *Service) Return(ctx context.Context, actor, id, version int64, reason string) error {
	reason = strings.TrimSpace(reason)
	if reason == "" || len([]rune(reason)) > 1000 {
		return apperr.ErrInvalid.WithMessage("请填写 1 至 1000 字的退回原因")
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		d, err := s.load(tx.Clauses(clause.Locking{Strength: "UPDATE"}), id)
		if err != nil {
			return err
		}
		if !d.independentReviewer(actor) {
			return errSelfApproval
		}
		if !d.Editable() || d.ApprovedBy != nil || d.TemplateID != string(ManagedFiremonPolicy) {
			return ErrNotEditable
		}
		if d.Version != version {
			return ErrConflict
		}
		now := s.now()
		if err := tx.Model(&d).Updates(map[string]any{"status": StatusReturned, "finished_at": now, "updated_at": now, "version": gorm.Expr("version + 1")}).Error; err != nil {
			return err
		}
		return addEvent(tx, id, &actor, "return", reason)
	})
}

func (h *Handler) returnOrder(c *gin.Context) {
	var in struct {
		Version int64  `json:"version" binding:"required,gt=0"`
		Reason  string `json:"reason" binding:"required,max=1000"`
	}
	id, err := httpx.BindIDJSON(c, "id", &in)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Respond(c, nil, h.svc.Return(c.Request.Context(), auth.Actor(c), id, in.Version, in.Reason))
}

func (h *Handler) approve(c *gin.Context) {
	var in Approval
	id, err := httpx.BindIDJSON(c, "id", &in)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	result, err := h.svc.Approve(c.Request.Context(), auth.Actor(c), id, in)
	httpx.Respond(c, result, err)
}

// recoverSchedules dispatches due approvals from PostgreSQL after a lost Redis
// message. The same version check guards the normal start task and recovery.
func (r *Runner) recoverSchedules(ctx context.Context) error {
	now := r.svc.now()
	var due []Deployment
	db := r.svc.db.WithContext(ctx)
	if err := db.Select("id", "version", "window_end").Where("status = ? AND approved_by IS NOT NULL AND scheduled_at <= ?", StatusScheduled, now).Find(&due).Error; err != nil {
		return fmt.Errorf("deploy: list scheduled deployments: %w", err)
	}
	for _, d := range due {
		err := db.Transaction(func(tx *gorm.DB) error {
			live := tx.Model(&Deployment{}).Where("id = ? AND version = ? AND status = ? AND NOT cancel_requested", d.ID, d.Version, StatusScheduled)
			if d.WindowEnd != nil && now.Before(*d.WindowEnd) {
				if err := live.Updates(map[string]any{"status": StatusQueued, "version": gorm.Expr("version + 1"), "updated_at": now}).Error; err != nil {
					return fmt.Errorf("deploy: recover scheduled deployment: %w", err)
				}
				return nil
			}
			res := live.Updates(map[string]any{"status": StatusFailed, "finished_at": now, "updated_at": now, "version": gorm.Expr("version + 1")})
			if res.Error != nil {
				return fmt.Errorf("deploy: expire schedule: %w", res.Error)
			}
			if res.RowsAffected == 0 {
				return nil
			}
			if err := tx.Model(&Target{}).Where("deployment_id = ? AND status = ?", d.ID, TargetPending).Updates(map[string]any{"status": TargetFailed, "error_code": "window_expired", "finished_at": now}).Error; err != nil {
				return fmt.Errorf("deploy: expire targets: %w", err)
			}
			return settle(tx, d.ID, now)
		})
		if err != nil {
			return err
		}
		if d.WindowEnd != nil && now.Before(*d.WindowEnd) {
			if err := r.svc.enqueueTargets(ctx, d.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

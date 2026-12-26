package fabric

import (
	"context"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/httpx"
)

// Review approves one immutable Fabric change revision for an execution window.
type Review struct {
	Version     int64     `json:"version" binding:"required,gt=0"`
	WindowStart time.Time `json:"windowStart" binding:"required"`
	WindowEnd   time.Time `json:"windowEnd" binding:"required"`
}

var errPlanUnavailable = apperr.New(apperr.KindConflict, "fabric.plan_unavailable", "变更计划不可用，请重新采集并生成预览")

var errWindow = apperr.New(apperr.KindConflict, "fabric.approval_required", "变更需要独立审批，并在批准的窗口内开始执行")

func (ch Change) approvedAt(at time.Time) bool {
	return ch.ApprovedBy != nil && *ch.ApprovedBy > 0 && *ch.ApprovedBy != ch.CreatedBy && ch.WindowStart != nil && ch.WindowEnd != nil &&
		!at.Before(*ch.WindowStart) && at.Before(*ch.WindowEnd)
}

// ApproveChange records an independent operator's review.
func (s *Service) ApproveChange(ctx context.Context, actor, id int64, in Review) (Change, error) {
	if !s.cfg.ChangesEnabled {
		return Change{}, ErrChangesDisabled
	}
	if in.WindowStart.IsZero() || !in.WindowEnd.After(in.WindowStart) || !in.WindowEnd.After(s.now()) {
		return Change{}, apperr.ErrInvalid.WithMessage("变更窗口无效")
	}
	db := s.db.WithContext(ctx)
	ch, err := s.loadChange(db, id)
	if err != nil {
		return Change{}, err
	}
	if ch.CreatedBy == actor {
		return Change{}, apperr.ErrForbidden.WithMessage("变更创建人不能审批自己的变更")
	}
	if ch.Status == ChangeDraft && ch.Version == in.Version {
		if err := verifyDraftPlans(db, ch); err != nil {
			return Change{}, err
		}
	}
	res := db.Model(&Change{}).Where("id = ? AND version = ? AND status = ?", id, in.Version, ChangeDraft).Updates(map[string]any{"approved_by": actor, "window_start": in.WindowStart, "window_end": in.WindowEnd, "version": gorm.Expr("version + 1"), "updated_at": s.now()})
	if err := database.Affected(res, ErrChangeConflict); err != nil {
		return Change{}, err
	}
	return s.loadChange(db, id)
}

func (h *Handler) approve(c *gin.Context) {
	var req Review
	id, err := httpx.BindIDJSON(c, "changeId", &req)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	result, err := h.svc.ApproveChange(c.Request.Context(), auth.Actor(c), id, req)
	httpx.Respond(c, result, err)
}

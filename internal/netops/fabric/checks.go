package fabric

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"github.com/gatework/motor/internal/netops/assurance"
	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/httpx"
)

// A new draft must postdate the disposition of the last verified but
// unsuccessful change on this segment. Other VNIs remain independent.
func checkReviewBarrier(db *gorm.DB, fabricID int64, vni int, created time.Time) error {
	var blocked bool
	if created.IsZero() {
		created = time.Now()
	}
	err := db.Raw(`SELECT EXISTS(
 SELECT 1 FROM fabric_changes c
 WHERE c.fabric_id = ? AND c.vni = ?
 AND EXISTS (SELECT 1 FROM fabric_change_targets t WHERE t.change_id = c.id AND t.verified AND t.status = 'failed')
 AND NOT EXISTS (SELECT 1 FROM fabric_checks r WHERE r.change_id = c.id AND r.phase = 'review' AND r.created_at <= ?)
 )`, fabricID, vni, created).Scan(&blocked).Error
	if err != nil {
		return fmt.Errorf("fabric: check pending reviews: %w", err)
	}
	if blocked {
		return errPlanUnavailable.WithMessage("此 VNI 有未完成的业务复核，请完成人工复核后重新规划")
	}
	return nil
}

// Check is an append-only observation or operator review. It cannot resume a batch.
type Check struct {
	ID        int64             `json:"id"`
	ChangeID  int64             `json:"changeId"`
	TargetID  *int64            `json:"targetId"`
	Phase     string            `json:"phase"`
	Result    string            `json:"result"`
	Detail    *assurance.Report `json:"detail" gorm:"serializer:json;type:jsonb"`
	Actor     *int64            `json:"actor"`
	Reason    string            `json:"reason,omitempty"`
	CreatedAt time.Time         `json:"createdAt"`
}

// TableName implements gorm's tabler.
func (Check) TableName() string { return "fabric_checks" }

func failureReport(code string) assurance.Report {
	return assurance.Report{Result: assurance.Unknown, Evidence: []assurance.Evidence{{Source: "fabric", Reason: code, Result: assurance.Unknown}}}
}

func (r *Runner) recordCheck(ctx context.Context, tg ChangeTarget, phase string, report assurance.Report) bool {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	row := Check{ChangeID: tg.ChangeID, TargetID: &tg.ID, Phase: phase, Result: report.Result, Detail: &report, CreatedAt: r.svc.now()}
	res := r.svc.db.WithContext(ctx).Create(&row)
	return res.Error == nil && res.RowsAffected == 1
}

// Checks returns chronologically ordered results for this revision.
func (s *Service) Checks(ctx context.Context, id int64) ([]Check, error) {
	db := s.db.WithContext(ctx)
	if _, err := s.loadChange(db, id); err != nil {
		return nil, err
	}
	var rows []Check
	if err := db.Where("change_id = ?", id).Order("id").Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("fabric: checks: %w", err)
	}
	return rows, nil
}

// RecordReview records the human disposition of a stopped batch.
func (s *Service) RecordReview(ctx context.Context, actor, id int64, reason string) (Check, error) {
	db := s.db.WithContext(ctx)
	ch, err := s.loadChange(db, id)
	if err != nil {
		return Check{}, err
	}
	if ch.Status != ChangeFailed && ch.Status != ChangeUncertain {
		return Check{}, ErrChangeConflict
	}
	reason = strings.TrimSpace(reason)
	if actor <= 0 || reason == "" {
		return Check{}, apperr.ErrInvalid
	}
	row := Check{ChangeID: id, Phase: "review", Result: "reviewed", Actor: &actor, Reason: reason, CreatedAt: s.now()}
	if err := db.Create(&row).Error; err != nil {
		return Check{}, fmt.Errorf("fabric: review: %w", err)
	}
	return row, nil
}

func (h *Handler) checks(c *gin.Context) {
	id, ok := paramID(c, "changeId")
	if !ok {
		return
	}
	out, err := h.svc.Checks(c.Request.Context(), id)
	httpx.Respond(c, out, err)
}

func (h *Handler) recordReview(c *gin.Context) {
	var in struct {
		Reason string `json:"reason" binding:"required,max=1000"`
	}
	id, err := httpx.BindIDJSON(c, "changeId", &in)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	out, err := h.svc.RecordReview(c.Request.Context(), auth.Actor(c), id, in.Reason)
	httpx.Respond(c, out, err)
}

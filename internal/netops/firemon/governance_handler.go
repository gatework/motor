package firemon

import (
	"context"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
)

func (h *Handler) registerGovernance(r gin.IRoutes, z *authz.Guard) {
	list, design, govern := z.Require(PermList), z.Require(PermDesign), z.Require(PermGovern)
	r.GET("/firemon/snapshots/:id/governance", list, design, h.governance)
	r.POST("/firemon/snapshots/:id/risk-reviews", list, design, h.createRiskReview)
	r.PUT("/firemon/snapshots/:id/risk-settings", list, design, govern, h.riskSettings)
	r.POST("/firemon/snapshots/:id/risk-exceptions", list, design, govern, h.approveRiskException)
	r.POST("/firemon/risk-exceptions/:id/revoke", list, design, govern, h.revokeRiskException)
}
func (h *Handler) governance(c *gin.Context) {
	type reviewTime struct {
		At time.Time `form:"at" time_format:"2006-01-02T15:04:05Z07:00"`
	}
	byIDQuery(c, func(ctx context.Context, id int64, in reviewTime) (GovernanceView, error) {
		return h.svc.Governance(ctx, id, in.At)
	})
}
func (h *Handler) riskSettings(c *gin.Context) {
	actor := auth.Actor(c)
	withBody(c, func(ctx context.Context, id int64, in RiskSettings) (RiskSettings, error) {
		return h.svc.SaveRiskSettings(ctx, actor, id, in)
	})
}
func (h *Handler) approveRiskException(c *gin.Context) {
	actor := auth.Actor(c)
	withBody(c, func(ctx context.Context, id int64, in RiskExceptionInput) (RiskException, error) {
		return h.svc.ApproveRiskException(ctx, actor, id, in)
	})
}
func (h *Handler) revokeRiskException(c *gin.Context) {
	actor := auth.Actor(c)
	byID(c, func(ctx context.Context, id int64) (any, error) {
		return nil, h.svc.RevokeRiskException(ctx, actor, id)
	})
}

func (h *Handler) createRiskReview(c *gin.Context) {
	type input struct {
		RequestKey      string `json:"requestKey" binding:"required,uuid"`
		SettingsVersion int64  `json:"settingsVersion" binding:"required,gt=0"`
	}
	actor := auth.Actor(c)
	withBody(c, func(ctx context.Context, id int64, in input) (LifecycleJob, error) {
		return h.svc.CreateLifecycleJob(ctx, actor, id, LifecycleInput{Kind: lifecycleRisk, RequestKey: in.RequestKey, SettingsVersion: in.SettingsVersion})
	})
}

package firemon

import (
	"context"

	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/page"
)

func (h *Handler) registerLifecycle(r gin.IRoutes, z *authz.Guard) {
	design := z.Require(PermDesign)
	r.GET("/firemon/snapshots/:id/lifecycle", design, h.lifecycleJobs)
	r.POST("/firemon/snapshots/:id/lifecycle", design, h.createLifecycle)
	r.GET("/firemon/lifecycle/:id", design, h.lifecycleJob)
	r.POST("/firemon/lifecycle/:id/cancel", design, h.cancelLifecycleJob)
}

func (h *Handler) lifecycleJobs(c *gin.Context) {
	type query struct {
		page.Query
		Kind string `form:"kind" binding:"omitempty,oneof=convergence cleanup migration"`
	}
	actor := auth.Actor(c)
	byIDQuery(c, func(ctx context.Context, id int64, q query) (page.Result[LifecycleJob], error) {
		return h.svc.lifecycleJobs(ctx, actor, id, q.Query, q.Kind)
	})
}

func (h *Handler) createLifecycle(c *gin.Context) {
	actor := auth.Actor(c)
	withBody(c, func(ctx context.Context, id int64, in LifecycleInput) (LifecycleJob, error) {
		if in.Kind == lifecycleRisk {
			return LifecycleJob{}, errLifecycleInput
		}
		return h.svc.CreateLifecycleJob(ctx, actor, id, in)
	})
}

func (h *Handler) lifecycleJob(c *gin.Context) {
	actor := auth.Actor(c)
	byID(c, func(ctx context.Context, id int64) (LifecycleJob, error) {
		job, err := h.svc.LifecycleJob(ctx, actor, id)
		if err == nil && job.Kind == lifecycleRisk {
			return LifecycleJob{}, errLifecycleNotFound
		}
		return job, err
	})
}

func (h *Handler) cancelLifecycleJob(c *gin.Context) {
	actor := auth.Actor(c)
	byID(c, func(ctx context.Context, id int64) (any, error) {
		return nil, h.svc.CancelLifecycleJob(ctx, actor, id)
	})
}

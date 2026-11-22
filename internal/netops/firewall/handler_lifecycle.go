package firewall

import (
	"context"

	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/page"
)

func (h *Handler) registerLifecycle(r gin.IRoutes, z *authz.Guard) {
	design := z.Require(PermDesign)
	r.GET("/firewalls/snapshots/:id/lifecycle", design, h.lifecycleJobs)
	r.POST("/firewalls/snapshots/:id/lifecycle", design, h.createLifecycle)
	r.GET("/firewalls/lifecycle/:id", design, h.lifecycleJob)
	r.POST("/firewalls/lifecycle/:id/cancel", design, h.cancelLifecycleJob)
}

func (h *Handler) lifecycleJobs(c *gin.Context) {
	actor := auth.Actor(c)
	byIDQuery(c, func(ctx context.Context, id int64, q page.Query) (page.Result[LifecycleJob], error) {
		return h.svc.LifecycleJobs(ctx, actor, id, q)
	})
}

func (h *Handler) createLifecycle(c *gin.Context) {
	actor := auth.Actor(c)
	withBody(c, func(ctx context.Context, id int64, in LifecycleInput) (LifecycleJob, error) {
		return h.svc.CreateLifecycleJob(ctx, actor, id, in)
	})
}

func (h *Handler) lifecycleJob(c *gin.Context) {
	actor := auth.Actor(c)
	byID(c, func(ctx context.Context, id int64) (LifecycleJob, error) { return h.svc.LifecycleJob(ctx, actor, id) })
}

func (h *Handler) cancelLifecycleJob(c *gin.Context) {
	actor := auth.Actor(c)
	byID(c, func(ctx context.Context, id int64) (any, error) {
		return nil, h.svc.CancelLifecycleJob(ctx, actor, id)
	})
}

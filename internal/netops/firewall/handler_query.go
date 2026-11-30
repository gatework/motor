package firewall

import (
	"context"

	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/page"
)

// registerQuery mounts policy query and design routes. Saved requests,
// analyses and drafts are visible to their creator only.
func (h *Handler) registerQuery(r gin.IRoutes, z *authz.Guard) {
	query, design := z.Require(PermQuery), z.Require(PermDesign)
	r.POST("/firewalls/normalize", query, h.normalize)
	r.GET("/firewalls/requests", query, h.requests)
	r.POST("/firewalls/requests", query, h.createRequest)
	r.GET("/firewalls/requests/:id", query, h.request)
	r.PUT("/firewalls/requests/:id", query, h.updateRequest)
	r.DELETE("/firewalls/requests/:id", query, h.deleteRequest)
	r.GET("/firewalls/requests/:id/analyses", query, h.analyses)
	r.POST("/firewalls/requests/:id/analyses", query, h.createAnalysis)
	r.GET("/firewalls/analyses/:id", query, h.analysis)
	r.POST("/firewalls/analyses/:id/cancel", query, h.cancelAnalysis)

	r.GET("/firewalls/drafts", design, h.drafts)
	r.POST("/firewalls/drafts", design, h.createDraft)
	r.GET("/firewalls/drafts/:id", design, h.draft)
	r.PUT("/firewalls/drafts/:id", design, h.updateDraft)
	r.POST("/firewalls/drafts/:id/reanalyze", design, h.reanalyze)
	r.POST("/firewalls/drafts/:id/cancel", design, h.cancelDraft)
}

func (h *Handler) normalize(c *gin.Context) { create(c, h.svc.Normalize) }

func (h *Handler) requests(c *gin.Context) {
	actor := auth.Actor(c)
	listBy(c, func(ctx context.Context, q page.Query) (page.Result[Request], error) {
		return h.svc.Requests(ctx, actor, q)
	})
}

func (h *Handler) createRequest(c *gin.Context) {
	actor := auth.Actor(c)
	create(c, func(ctx context.Context, in RequestInput) (Request, error) {
		return h.svc.CreateRequest(ctx, actor, in)
	})
}

func (h *Handler) request(c *gin.Context) {
	actor := auth.Actor(c)
	byID(c, func(ctx context.Context, id int64) (Request, error) { return h.svc.Request(ctx, actor, id) })
}

func (h *Handler) updateRequest(c *gin.Context) {
	actor := auth.Actor(c)
	withBody(c, func(ctx context.Context, id int64, in RequestInput) (Request, error) {
		return h.svc.UpdateRequest(ctx, actor, id, in)
	})
}

func (h *Handler) deleteRequest(c *gin.Context) {
	actor := auth.Actor(c)
	removeVersioned(c, func(ctx context.Context, id, version int64) error {
		return h.svc.DeleteRequest(ctx, actor, id, version)
	})
}

func (h *Handler) analyses(c *gin.Context) {
	actor := auth.Actor(c)
	byIDQuery(c, func(ctx context.Context, id int64, q page.Query) (page.Result[Analysis], error) {
		return h.svc.Analyses(ctx, actor, id, q)
	})
}

func (h *Handler) createAnalysis(c *gin.Context) {
	actor := auth.Actor(c)
	withBody(c, func(ctx context.Context, id int64, in AnalysisInput) (Analysis, error) {
		return h.svc.CreateAnalysis(ctx, actor, id, in)
	})
}

func (h *Handler) analysis(c *gin.Context) {
	actor := auth.Actor(c)
	byID(c, func(ctx context.Context, id int64) (AnalysisView, error) { return h.svc.Analysis(ctx, actor, id) })
}

func (h *Handler) cancelAnalysis(c *gin.Context) {
	actor := auth.Actor(c)
	byID(c, func(ctx context.Context, id int64) (any, error) { return nil, h.svc.CancelAnalysis(ctx, actor, id) })
}

func (h *Handler) drafts(c *gin.Context) {
	actor := auth.Actor(c)
	listBy(c, func(ctx context.Context, q page.Query) (page.Result[Draft], error) {
		return h.svc.Drafts(ctx, actor, q)
	})
}

func (h *Handler) createDraft(c *gin.Context) {
	actor := auth.Actor(c)
	create(c, func(ctx context.Context, in DraftInput) (Draft, error) { return h.svc.CreateDraft(ctx, actor, in) })
}

func (h *Handler) draft(c *gin.Context) {
	actor := auth.Actor(c)
	byID(c, func(ctx context.Context, id int64) (DraftView, error) { return h.svc.Draft(ctx, actor, id) })
}

func (h *Handler) updateDraft(c *gin.Context) {
	actor := auth.Actor(c)
	withBody(c, func(ctx context.Context, id int64, in DraftEdit) (DraftView, error) {
		return h.svc.UpdateDraft(ctx, actor, id, in)
	})
}

type versionBody struct {
	Version int64 `json:"version" binding:"required,gt=0"`
}

func (h *Handler) reanalyze(c *gin.Context) {
	actor := auth.Actor(c)
	withBody(c, func(ctx context.Context, id int64, in versionBody) (DraftView, error) {
		return h.svc.Reanalyze(ctx, actor, id, in.Version)
	})
}

func (h *Handler) cancelDraft(c *gin.Context) {
	actor := auth.Actor(c)
	byID(c, func(ctx context.Context, id int64) (any, error) { return nil, h.svc.CancelDraft(ctx, actor, id) })
}

package firewall

import (
	"context"

	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/httpx"
)

func (h *Handler) registerAppliances(r gin.IRoutes, z *authz.Guard) {
	list, onboard := z.Require(PermList), z.Require(PermOnboard)
	r.GET("/firewalls/appliances", list, h.appliances)
	r.POST("/firewalls/appliances/discover", onboard, h.discover)
	r.POST("/firewalls/appliances/onboard", onboard, h.onboard)
	r.GET("/firewalls/appliances/:id", list, h.appliance)
	r.POST("/firewalls/appliances/:id/ignore", onboard, h.ignoreAppliance)
	r.POST("/firewalls/appliances/:id/restore", onboard, h.restoreAppliance)
	r.POST("/firewalls/appliances/:id/offboard", onboard, h.offboard)

	r.GET("/firewalls/clusters", list, h.clusters)
	r.GET("/firewalls/clusters/:id", list, h.cluster)
	r.PUT("/firewalls/clusters/:id", onboard, h.updateCluster)
	r.POST("/firewalls/clusters/:id/members", onboard, h.addMember)
	r.POST("/firewalls/clusters/:id/switchover", onboard, h.switchover)
}

func (h *Handler) appliances(c *gin.Context) { listBy(c, h.svc.Appliances) }

func (h *Handler) appliance(c *gin.Context) { byID(c, h.svc.Appliance) }

func (h *Handler) discover(c *gin.Context) {
	res, err := h.svc.Discover(c.Request.Context())
	httpx.Respond(c, res, err)
}

func (h *Handler) onboard(c *gin.Context) {
	actor := auth.Actor(c)
	create(c, func(ctx context.Context, in OnboardInput) (OnboardResult, error) {
		return h.svc.Onboard(ctx, actor, in)
	})
}

func (h *Handler) ignoreAppliance(c *gin.Context) {
	withBody(c, func(ctx context.Context, id int64, in httpx.Version) (ApplianceView, error) {
		return h.svc.SetApplianceIgnored(ctx, id, in.Version, true)
	})
}

func (h *Handler) restoreAppliance(c *gin.Context) {
	withBody(c, func(ctx context.Context, id int64, in httpx.Version) (ApplianceView, error) {
		return h.svc.SetApplianceIgnored(ctx, id, in.Version, false)
	})
}

func (h *Handler) offboard(c *gin.Context) {
	withBody(c, func(ctx context.Context, id int64, in httpx.Version) (any, error) {
		return nil, h.svc.Offboard(ctx, id, in.Version)
	})
}

func (h *Handler) clusters(c *gin.Context) { listBy(c, h.svc.Clusters) }

func (h *Handler) cluster(c *gin.Context) { byID(c, h.svc.Cluster) }

func (h *Handler) updateCluster(c *gin.Context) {
	actor := auth.Actor(c)
	withBody(c, func(ctx context.Context, id int64, in ClusterUpdate) (ClusterView, error) {
		return h.svc.UpdateCluster(ctx, actor, id, in)
	})
}

func (h *Handler) addMember(c *gin.Context) {
	actor := auth.Actor(c)
	withBody(c, func(ctx context.Context, id int64, in MemberInput) (ClusterView, error) {
		return h.svc.AddMember(ctx, actor, id, in)
	})
}

func (h *Handler) switchover(c *gin.Context) {
	actor := auth.Actor(c)
	withBody(c, func(ctx context.Context, id int64, in SwitchoverInput) (ClusterView, error) {
		return h.svc.Switchover(ctx, actor, id, in)
	})
}

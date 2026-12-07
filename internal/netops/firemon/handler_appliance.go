package firemon

import (
	"context"

	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/httpx"
)

func (h *Handler) registerAppliances(r gin.IRoutes, z *authz.Guard) {
	list, onboard := z.Require(PermList), z.Require(PermOnboard)
	r.GET("/firemon/appliances", list, h.appliances)
	r.POST("/firemon/appliances/discover", onboard, h.discover)
	r.POST("/firemon/appliances/onboard", onboard, h.onboard)
	r.GET("/firemon/appliances/:id", list, h.appliance)
	r.GET("/firemon/appliances/:id/connection", list, z.Require(device.PermQuery), h.applianceConnection)
	r.PUT("/firemon/appliances/:id/connection", list, z.Require(device.PermConnection), h.setApplianceConnection)
	r.POST("/firemon/appliances/:id/ignore", onboard, h.ignoreAppliance)
	r.POST("/firemon/appliances/:id/restore", onboard, h.restoreAppliance)
	r.POST("/firemon/appliances/:id/offboard", onboard, h.offboard)

	r.GET("/firemon/clusters", list, h.clusters)
	r.GET("/firemon/clusters/:id", list, h.cluster)
	r.PUT("/firemon/clusters/:id", onboard, h.updateCluster)
	r.POST("/firemon/clusters/:id/members", onboard, h.addMember)
	r.POST("/firemon/clusters/:id/switchover", onboard, h.switchover)
}

func (h *Handler) appliances(c *gin.Context) { listBy(c, h.svc.Appliances) }

func (h *Handler) appliance(c *gin.Context) { byID(c, h.svc.Appliance) }

func (h *Handler) applianceConnection(c *gin.Context) { byID(c, h.svc.ApplianceConnection) }

func (h *Handler) setApplianceConnection(c *gin.Context) {
	actor := auth.Actor(c)
	withBody(c, func(ctx context.Context, id int64, in access.ConnectionInput) (access.Connection, error) {
		return h.svc.SetApplianceConnection(ctx, actor, id, in)
	})
}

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

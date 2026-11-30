package access

import (
	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/httpx"
	"github.com/gatework/motor/internal/platform/page"
)

// Permission keys owned by access.
const (
	PermLeaseList    = "network:lease:list"
	PermLeaseRelease = "network:lease:release"
)

// Permissions returns the permission tree nodes access declares. The
// connection permission belongs to device, since it edits a device.
func Permissions() []authz.Permission {
	return authz.Resource("network", "network:lease", "设备租约", 9,
		authz.ActionList, authz.Action{Name: "release", Label: "解除隔离"})
}

// Handler serves device connections and leases.
type Handler struct {
	connections *Connections
	leases      *Leases
}

// NewHandler returns the access handler.
func NewHandler(connections *Connections, leases *Leases) *Handler {
	return &Handler{connections: connections, leases: leases}
}

// Register mounts the access routes.
func (h *Handler) Register(r gin.IRoutes, z *authz.Guard) {
	r.GET("/devices/:id/connection", z.Require(device.PermQuery), h.connection)
	r.PUT("/devices/:id/connection", z.Require(device.PermConnection), h.setConnection)
	r.GET("/connection-profiles", z.Require(device.PermQuery), h.profiles)
	r.GET("/leases", z.Require(PermLeaseList), h.list)
	r.GET("/leases/:deviceId", z.Require(PermLeaseList), h.deviceLease)
	r.POST("/leases/:deviceId/release", z.Require(PermLeaseRelease), h.release)
}

func (h *Handler) connection(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.connections.Effective(c.Request.Context(), id)
	httpx.Respond(c, res, err)
}

func (h *Handler) setConnection(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var in ConnectionInput
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.connections.Set(c.Request.Context(), auth.Actor(c), id, in)
	httpx.Respond(c, res, err)
}

func (h *Handler) profiles(c *gin.Context) {
	httpx.OK(c, h.connections.Profiles())
}

func (h *Handler) list(c *gin.Context) {
	res, err := h.leases.List(c.Request.Context())
	httpx.Respond(c, res, err)
}

func (h *Handler) release(c *gin.Context) {
	id, err := httpx.ParamID(c, "deviceId")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var in ReleaseInput
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.leases.ClearQuarantine(c.Request.Context(), auth.Actor(c), id, in)
	httpx.Respond(c, res, err)
}

func (h *Handler) deviceLease(c *gin.Context) {
	id, err := httpx.ParamID(c, "deviceId")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var query page.Query
	if err := httpx.BindQuery(c, &query); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.leases.History(c.Request.Context(), id, query)
	httpx.Respond(c, res, err)
}

package wireless

import (
	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/csvx"
	"github.com/gatework/motor/internal/platform/httpx"
)

// Permission keys owned by wireless.
const (
	PermList    = "network:wireless:list"
	PermQuery   = "network:wireless:query"
	PermAction  = "network:wireless:action"
	PermCollect = "network:wireless:collect"
	PermEdit    = "network:wireless:edit"
	PermImport  = "network:wireless:import"
	PermExport  = "network:wireless:export"
)

// Permissions returns the permission tree nodes wireless declares.
func Permissions() []authz.Permission {
	return authz.Resource("network", "network:wireless", "无线管理", 8,
		authz.ActionList, authz.ActionQuery, authz.Action{Name: "action", Label: "客户端操作"}, authz.Action{Name: "collect", Label: "采集"}, authz.ActionEdit,
		authz.Action{Name: "import", Label: "导入"}, authz.ActionExport)
}

// Handler serves wireless controllers and their resources.
type Handler struct {
	svc *Service
}

// NewHandler returns the wireless handler.
func NewHandler(svc *Service) *Handler {
	return &Handler{svc: svc}
}

// Register mounts the wireless routes.
func (h *Handler) Register(r gin.IRoutes, z *authz.Guard) {
	r.GET("/wireless/controllers", z.Require(PermList), h.controllers)
	r.GET("/wireless/groups", z.Require(PermList), h.groups)
	r.GET("/wireless/switches", z.Require(PermEdit), h.switches)
	r.GET("/wireless/clients", z.Require(PermQuery), h.searchClients)
	r.GET("/wireless/clients/:id", z.Require(PermQuery), h.client)
	r.GET("/wireless/access-points/:id", z.Require(PermQuery), h.accessPoint)
	r.PUT("/wireless/access-points/:id/management", z.Require(PermEdit), h.management)
	r.PUT("/wireless/access-points/:id/neighbor", z.Require(PermEdit), h.neighbor)
	r.POST("/wireless/imports/preview", z.Require(PermImport), h.previewImport)
	r.POST("/wireless/imports/commit", z.Require(PermImport), h.commitImport)
	r.GET("/wireless/controllers/:id", z.Require(PermQuery), h.controller)
	r.GET("/wireless/controllers/:id/analysis", z.Require(PermQuery), h.analysis)
	r.GET("/wireless/controllers/:id/access-points", z.Require(PermQuery), h.accessPoints)
	r.GET("/wireless/controllers/:id/radios", z.Require(PermQuery), h.radios)
	r.GET("/wireless/controllers/:id/bsses", z.Require(PermQuery), h.bsses)
	r.GET("/wireless/controllers/:id/clients", z.Require(PermQuery), h.clients)
	r.GET("/wireless/controllers/:id/collections", z.Require(PermQuery), h.collections)
	r.POST("/wireless/controllers/:id/collections", z.Require(PermCollect), h.collect)
	r.GET("/wireless/controllers/:id/collections/:collectionId", z.Require(PermQuery), h.collection)
	r.GET("/wireless/controllers/:id/exports/:kind", z.Require(PermExport), h.export)
}

func (h *Handler) controllers(c *gin.Context) {
	var f ControllerFilter
	if err := httpx.BindQuery(c, &f); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Controllers(c.Request.Context(), f)
	httpx.Respond(c, res, err)
}

func (h *Handler) groups(c *gin.Context) {
	res, err := h.svc.Groups(c.Request.Context())
	httpx.Respond(c, res, err)
}

func (h *Handler) switches(c *gin.Context) {
	var f SwitchFilter
	if err := httpx.BindQuery(c, &f); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Switches(c.Request.Context(), f)
	httpx.Respond(c, res, err)
}

func (h *Handler) searchClients(c *gin.Context) {
	var f ClientSearch
	if err := httpx.BindQuery(c, &f); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.SearchClients(c.Request.Context(), f)
	httpx.Respond(c, res, err)
}

func (h *Handler) client(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Client(c.Request.Context(), id)
	httpx.Respond(c, res, err)
}

func (h *Handler) accessPoint(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.AccessPoint(c.Request.Context(), id)
	httpx.Respond(c, res, err)
}

func (h *Handler) management(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var in ManagementInput
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.UpdateManagement(c.Request.Context(), auth.Actor(c), id, in)
	httpx.Respond(c, res, err)
}

func (h *Handler) neighbor(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var in NeighborInput
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Associate(c.Request.Context(), auth.Actor(c), id, in)
	httpx.Respond(c, res, err)
}

func (h *Handler) previewImport(c *gin.Context) {
	var in ImportInput
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.PreviewImport(c.Request.Context(), in)
	httpx.Respond(c, res, err)
}

func (h *Handler) commitImport(c *gin.Context) {
	var in ImportInput
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.CommitImport(c.Request.Context(), auth.Actor(c), in)
	httpx.Respond(c, res, err)
}

func (h *Handler) controller(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Controller(c.Request.Context(), id)
	httpx.Respond(c, res, err)
}

func (h *Handler) analysis(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Analyze(c.Request.Context(), id)
	httpx.Respond(c, res, err)
}

// resourceRequest binds the controller ID and the resource filter.
func resourceRequest(c *gin.Context) (int64, ResourceFilter, bool) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return 0, ResourceFilter{}, false
	}
	var f ResourceFilter
	if err := httpx.BindQuery(c, &f); err != nil {
		httpx.Fail(c, err)
		return 0, ResourceFilter{}, false
	}
	return id, f, true
}

func (h *Handler) accessPoints(c *gin.Context) {
	if id, f, ok := resourceRequest(c); ok {
		res, err := h.svc.AccessPoints(c.Request.Context(), id, f)
		httpx.Respond(c, res, err)
	}
}

func (h *Handler) radios(c *gin.Context) {
	if id, f, ok := resourceRequest(c); ok {
		res, err := h.svc.Radios(c.Request.Context(), id, f)
		httpx.Respond(c, res, err)
	}
}

func (h *Handler) bsses(c *gin.Context) {
	if id, f, ok := resourceRequest(c); ok {
		res, err := h.svc.BSSes(c.Request.Context(), id, f)
		httpx.Respond(c, res, err)
	}
}

func (h *Handler) clients(c *gin.Context) {
	if id, f, ok := resourceRequest(c); ok {
		res, err := h.svc.Clients(c.Request.Context(), id, f)
		httpx.Respond(c, res, err)
	}
}

func (h *Handler) collections(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var f CollectionFilter
	if err := httpx.BindQuery(c, &f); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Collections(c.Request.Context(), id, f)
	httpx.Respond(c, res, err)
}

func (h *Handler) collect(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var in CollectInput
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Collect(c.Request.Context(), auth.Actor(c), id, in)
	httpx.Respond(c, res, err)
}

func (h *Handler) collection(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	collectionID, err := httpx.ParamID(c, "collectionId")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Collection(c.Request.Context(), id, collectionID)
	httpx.Respond(c, res, err)
}

func (h *Handler) export(c *gin.Context) {
	id, f, ok := resourceRequest(c)
	if !ok {
		return
	}
	t, err := h.svc.Export(c.Request.Context(), id, c.Param("kind"), f)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	if err := csvx.Download(c, t.Name, t.Header, t.Rows); err != nil {
		httpx.Logger(c).ErrorContext(c.Request.Context(), "wireless export interrupted", "error", err)
	}
}

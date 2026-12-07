package system

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/httpx"
)

// Route is one registered API endpoint.
type Route struct {
	Method string `json:"method"`
	Path   string `json:"path"`
}

// Handler serves system administration.
type Handler struct {
	isAdministrator func(context.Context, int64) (bool, error)
	dictionaries    *Dictionaries
	settings        *Settings
	audit           *Audit
	host            *Host
	routes          func() []Route
}

// NewHandler returns the system handler. routes lists the mounted
// endpoints when the catalogue is requested.
func NewHandler(d *Dictionaries, s *Settings, a *Audit, h *Host, routes func() []Route, isAdministrator func(context.Context, int64) (bool, error)) *Handler {
	return &Handler{dictionaries: d, settings: s, audit: a, host: h, routes: routes, isAdministrator: isAdministrator}
}

// Register mounts the public routes on public and the guarded ones on authed.
func (h *Handler) Register(public, authed gin.IRoutes, z *authz.Guard) {
	public.GET("/public/settings", h.publicSettings)

	authed.GET("/dictionaries", z.Require(PermDictionaryList), h.listDictionaries)
	authed.GET("/dictionaries/:id", z.Require(PermDictionaryList), h.getDictionary)
	authed.POST("/dictionaries", z.Require(PermDictionaryCreate), h.createDictionary)
	authed.PUT("/dictionaries/:id", z.Require(PermDictionaryEdit), h.updateDictionary)
	authed.DELETE("/dictionaries", z.Require(PermDictionaryRemove), h.deleteDictionaries)
	authed.GET("/dictionaries/:id/entries", z.Require(PermDictionaryList), h.listEntries)
	authed.POST("/dictionaries/:id/entries", z.Require(PermDictionaryEdit), h.createEntry)
	authed.PUT("/dictionary-entries/:id", z.Require(PermDictionaryEdit), h.updateEntry)
	authed.DELETE("/dictionary-entries", z.Require(PermDictionaryEdit), h.deleteEntries)
	authed.GET("/dictionary-options/:code", h.options)

	authed.GET("/settings", z.Require(PermSettingList), h.listSettings)
	authed.PUT("/settings/:key", z.Require(PermSettingEdit), h.setSetting)

	authed.GET("/audit/logins", z.Require(PermAuditList), h.logins)
	authed.GET("/audit/operations", z.Require(PermAuditList), h.operations)
	authed.DELETE("/audit", z.Require(PermAuditRemove), h.prune)

	authed.GET("/system/host", z.Require(PermHostView), h.hostInfo)
	authed.GET("/system/routes", z.Require(PermRouteList), h.listRoutes)
}

func (h *Handler) listDictionaries(c *gin.Context) {
	var f DictionaryFilter
	if err := httpx.BindQuery(c, &f); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.dictionaries.List(c.Request.Context(), f)
	httpx.Respond(c, res, err)
}

func (h *Handler) getDictionary(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	d, err := h.dictionaries.Get(c.Request.Context(), id)
	httpx.Respond(c, d, err)
}

func (h *Handler) createDictionary(c *gin.Context) {
	var in DictionaryInput
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	d, err := h.dictionaries.Create(c.Request.Context(), auth.Actor(c), in)
	httpx.Respond(c, d, err)
}

func (h *Handler) updateDictionary(c *gin.Context) {
	var in DictionaryInput
	id, err := httpx.BindIDJSON(c, "id", &in)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Respond(c, nil, h.dictionaries.Update(c.Request.Context(), auth.Actor(c), id, in))
}

func (h *Handler) deleteDictionaries(c *gin.Context) {
	var req httpx.IDs
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Respond(c, nil, h.dictionaries.Delete(c.Request.Context(), req.IDs))
}

func (h *Handler) listEntries(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.dictionaries.Entries(c.Request.Context(), id)
	httpx.Respond(c, res, err)
}

func (h *Handler) createEntry(c *gin.Context) {
	var in EntryInput
	id, err := httpx.BindIDJSON(c, "id", &in)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	e, err := h.dictionaries.CreateEntry(c.Request.Context(), auth.Actor(c), id, in)
	httpx.Respond(c, e, err)
}

func (h *Handler) updateEntry(c *gin.Context) {
	var in EntryInput
	id, err := httpx.BindIDJSON(c, "id", &in)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Respond(c, nil, h.dictionaries.UpdateEntry(c.Request.Context(), auth.Actor(c), id, in))
}

func (h *Handler) deleteEntries(c *gin.Context) {
	var req httpx.IDs
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Respond(c, nil, h.dictionaries.DeleteEntries(c.Request.Context(), req.IDs))
}

func (h *Handler) options(c *gin.Context) {
	res, err := h.dictionaries.Options(c.Request.Context(), c.Param("code"))
	httpx.Respond(c, res, err)
}

func (h *Handler) publicSettings(c *gin.Context) {
	res, err := h.settings.Public(c.Request.Context())
	httpx.Respond(c, res, err)
}

func (h *Handler) listSettings(c *gin.Context) {
	res, err := h.settings.List(c.Request.Context())
	httpx.Respond(c, res, err)
}

type settingRequest struct {
	Value string `json:"value" binding:"max=4000"`
}

func (h *Handler) setSetting(c *gin.Context) {
	var req settingRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Respond(c, nil, h.settings.Set(c.Request.Context(), auth.Actor(c), c.Param("key"), req.Value))
}

func (h *Handler) logins(c *gin.Context) {
	var f AuditFilter
	if err := httpx.BindQuery(c, &f); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.audit.Logins(c.Request.Context(), f)
	httpx.Respond(c, res, err)
}

func (h *Handler) operations(c *gin.Context) {
	var f AuditFilter
	if err := httpx.BindQuery(c, &f); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.audit.Operations(c.Request.Context(), f)
	httpx.Respond(c, res, err)
}

type pruneRequest struct {
	Before time.Time `form:"before" time_format:"2006-01-02T15:04:05Z07:00" binding:"required"`
}

func (h *Handler) prune(c *gin.Context) {
	allowed, err := h.isAdministrator(c.Request.Context(), auth.Actor(c))
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	if !allowed {
		httpx.Fail(c, apperr.ErrForbidden)
		return
	}
	var req pruneRequest
	if err := httpx.BindQuery(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	if req.Before.After(time.Now()) {
		httpx.Fail(c, apperr.ErrInvalid.WithMessage("只能清理过去的日志"))
		return
	}
	n, err := h.audit.Prune(c.Request.Context(), req.Before)
	httpx.Respond(c, gin.H{"deleted": n}, err)
}

func (h *Handler) hostInfo(c *gin.Context) {
	info, err := h.host.Sample(c.Request.Context())
	httpx.Respond(c, info, err)
}

func (h *Handler) listRoutes(c *gin.Context) {
	routes := h.routes()
	slices.SortFunc(routes, func(a, b Route) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Method, b.Method))
	})
	httpx.OK(c, routes)
}

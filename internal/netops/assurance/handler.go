package assurance

import (
	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/httpx"
)

// Permissions for the diagnosis and binding APIs.
const (
	PermQuery = "network:assurance:query"
	PermEdit  = "network:assurance:edit"
)

// Permissions returns the role catalogue entries.
func Permissions() []authz.Permission {
	return authz.Resource("network", "network:assurance", "联合诊断", 11, authz.ActionQuery, authz.ActionEdit)
}

type handler struct{ s *Service }

// RegisterRoutes mounts the authenticated diagnostic resources.
func (s *Service) RegisterRoutes(r gin.IRoutes, g *authz.Guard) {
	h := handler{s}
	r.POST("/assessments", g.Require(PermQuery), h.start)
	r.GET("/assessments/:id", g.Require(PermQuery), h.get)
	r.GET("/port-bindings", g.Require(PermQuery), h.list)
	r.POST("/port-bindings", g.Require(PermEdit), h.bind)
	r.PUT("/port-bindings/:id", g.Require(PermEdit), h.bind)
}

func (h handler) start(c *gin.Context) {
	var q Query
	if err := httpx.BindJSON(c, &q); err != nil {
		httpx.Fail(c, err)
		return
	}
	result, err := h.s.Start(c.Request.Context(), auth.Actor(c), q)
	httpx.Respond(c, result, err)
}

func (h handler) get(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	result, err := h.s.Get(c.Request.Context(), auth.Actor(c), id)
	httpx.Respond(c, result, err)
}

func (h handler) list(c *gin.Context) {
	var f Filter
	if err := httpx.BindQuery(c, &f); err != nil {
		httpx.Fail(c, err)
		return
	}
	result, err := h.s.Bindings(c.Request.Context(), f)
	httpx.Respond(c, result, err)
}

func (h handler) bind(c *gin.Context) {
	var in BindingInput
	var id int64
	var err error
	if c.Param("id") == "" {
		err = httpx.BindJSON(c, &in)
	} else {
		id, err = httpx.BindIDJSON(c, "id", &in)
	}
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	result, err := h.s.Bind(c.Request.Context(), auth.Actor(c), id, in)
	httpx.Respond(c, result, err)
}

package diagnostic

import (
	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/httpx"
)

// PermRun allows running diagnostics.
const PermRun = "network:diagnostic:run"

// Permissions returns the permission tree nodes diagnostic declares.
func Permissions() []authz.Permission {
	return authz.Resource("network", "network:diagnostic", "网络诊断", 4,
		authz.Action{Name: "run", Label: "执行"})
}

// Handler serves diagnostics.
type Handler struct {
	runs *Service
}

// NewHandler returns the diagnostic handler.
func NewHandler(runs *Service) *Handler {
	return &Handler{runs: runs}
}

// Register mounts the diagnostic routes.
func (h *Handler) Register(r gin.IRoutes, z *authz.Guard) {
	r.GET("/diagnostics/server", z.Require(PermRun), h.server)
	r.POST("/diagnostics", z.Require(PermRun), h.start)
	r.GET("/diagnostics/:id", z.Require(PermRun), h.get)
	r.DELETE("/diagnostics/:id", z.Require(PermRun), h.stop)
}

func (h *Handler) server(c *gin.Context) {
	httpx.OK(c, h.runs.Server())
}

func (h *Handler) start(c *gin.Context) {
	var r Request
	if err := httpx.BindJSON(c, &r); err != nil {
		httpx.Fail(c, err)
		return
	}
	run, err := h.runs.Start(c.Request.Context(), auth.Actor(c), r)
	httpx.Respond(c, run, err)
}

func (h *Handler) get(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	run, err := h.runs.Get(c.Request.Context(), auth.Actor(c), id)
	httpx.Respond(c, run, err)
}

func (h *Handler) stop(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Respond(c, nil, h.runs.Stop(c.Request.Context(), auth.Actor(c), id))
}

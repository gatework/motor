package job

import (
	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/httpx"
	"github.com/gatework/motor/internal/platform/page"
)

// Permission keys owned by job.
const (
	PermList   = "system:job:list"
	PermQuery  = "system:job:query"
	PermCreate = "system:job:create"
	PermEdit   = "system:job:edit"
	PermRemove = "system:job:remove"
	PermRun    = "system:job:run"
)

// Permissions returns the permission tree nodes job declares.
func Permissions() []authz.Permission {
	return authz.Resource("system", "system:job", "定时任务", 15,
		authz.ActionList, authz.ActionQuery, authz.ActionCreate, authz.ActionEdit, authz.ActionRemove,
		authz.Action{Name: "run", Label: "立即执行"})
}

// Handler serves job administration.
type Handler struct {
	jobs   *Service
	runner *Runner
}

// NewHandler returns the job handler.
func NewHandler(jobs *Service, runner *Runner) *Handler {
	return &Handler{jobs: jobs, runner: runner}
}

// Register mounts the job routes.
func (h *Handler) Register(r gin.IRoutes, z *authz.Guard) {
	r.GET("/jobs", z.Require(PermList), h.list)
	r.GET("/jobs/builtins", z.Require(PermList), h.builtins)
	r.GET("/jobs/:id", z.Require(PermQuery), h.get)
	r.POST("/jobs", z.Require(PermCreate), h.create)
	r.PUT("/jobs/:id", z.Require(PermEdit), h.update)
	r.POST("/jobs/:id/enable", z.Require(PermEdit), h.enable)
	r.POST("/jobs/:id/disable", z.Require(PermEdit), h.disable)
	r.POST("/jobs/:id/run", z.Require(PermRun), h.run)
	r.DELETE("/jobs", z.Require(PermRemove), h.remove)
	r.GET("/jobs/:id/runs", z.Require(PermQuery), h.runs)
	r.GET("/job-runs/:id", z.Require(PermQuery), h.getRun)
}

func (h *Handler) list(c *gin.Context) {
	var f Filter
	if err := httpx.BindQuery(c, &f); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.jobs.List(c.Request.Context(), f)
	httpx.Respond(c, res, err)
}

func (h *Handler) builtins(c *gin.Context) {
	httpx.OK(c, h.jobs.Builtins())
}

func (h *Handler) get(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	j, err := h.jobs.Get(c.Request.Context(), id)
	httpx.Respond(c, j, err)
}

func (h *Handler) create(c *gin.Context) {
	var in Input
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	j, err := h.jobs.Create(c.Request.Context(), auth.Actor(c), in)
	httpx.Respond(c, j, err)
}

func (h *Handler) update(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var in Input
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	j, err := h.jobs.Update(c.Request.Context(), auth.Actor(c), id, in)
	httpx.Respond(c, j, err)
}

func (h *Handler) enable(c *gin.Context)  { h.setStatus(c, StatusEnabled) }
func (h *Handler) disable(c *gin.Context) { h.setStatus(c, StatusDisabled) }

func (h *Handler) setStatus(c *gin.Context, s Status) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Respond(c, nil, h.jobs.SetStatus(c.Request.Context(), auth.Actor(c), id, s))
}

func (h *Handler) run(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Respond(c, nil, h.jobs.RunNow(c.Request.Context(), id))
}

func (h *Handler) remove(c *gin.Context) {
	var req httpx.IDs
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Respond(c, nil, h.jobs.Delete(c.Request.Context(), req.IDs))
}

func (h *Handler) runs(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var q page.Query
	if err := httpx.BindQuery(c, &q); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.runner.Runs(c.Request.Context(), id, q)
	httpx.Respond(c, res, err)
}

func (h *Handler) getRun(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	run, err := h.runner.Run(c.Request.Context(), id)
	httpx.Respond(c, run, err)
}

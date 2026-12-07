package deploy

import (
	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/httpx"
)

// Permission keys owned by deploy.
const (
	PermList    = "network:deploy:list"
	PermQuery   = "network:deploy:query"
	PermCreate  = "network:deploy:create"
	PermEdit    = "network:deploy:edit"
	PermExecute = "network:deploy:execute"
	PermCancel  = "network:deploy:cancel"
	PermScript  = "network:deploy:script"
	PermApprove = "network:deploy:approve"
	PermRetry   = "network:deploy:retry"
)

// Permissions returns the permission tree nodes deploy declares.
func Permissions() []authz.Permission {
	return authz.Resource("network", "network:deploy", "配置下发", 5,
		authz.ActionList, authz.ActionQuery, authz.ActionCreate, authz.ActionEdit,
		authz.Action{Name: "execute", Label: "执行"}, authz.Action{Name: "cancel", Label: "取消"},
		authz.Action{Name: "retry", Label: "重试"}, authz.Action{Name: "approve", Label: "审批变更窗口"}, authz.Action{Name: "script", Label: "编写原始脚本"})
}

// Handler serves deployments.
type Handler struct {
	svc *Service
}

// NewHandler returns the deploy handler.
func NewHandler(svc *Service) *Handler {
	return &Handler{svc: svc}
}

// Register mounts the deploy routes.
func (h *Handler) Register(r gin.IRoutes, z *authz.Guard) {
	h.registerReview(r, z)
	r.GET("/deployments/templates", z.Require(PermCreate), func(c *gin.Context) { httpx.OK(c, templates) })
	r.POST("/deployments/from-template", z.Require(PermCreate), h.fromTemplate)
	r.POST("/deployments", z.Require(PermCreate), z.Require(PermScript), h.create)
	r.PUT("/deployments/:id", z.Require(PermEdit), z.Require(PermScript), h.update)
	r.POST("/deployments/:id/retry", z.Require(PermRetry), h.retry)
	r.GET("/devices/:id/deployment-targets/:targetId", z.Require(PermQuery), h.deviceTarget)
}

// RegisterFiremonReview mounts only the lifecycle of server-designed FireMon policies.
func (h *Handler) RegisterFiremonReview(r gin.IRoutes, z *authz.Guard) {
	scoped := *h.svc
	scoped.reviewKind = ManagedFiremonPolicy
	h = NewHandler(&scoped)
	h.registerReview(r, z)
	r.POST("/deployments/:id/return", z.Require(PermApprove), h.returnOrder)
	r.GET("/deployments/workspace", z.Require(PermList), z.Require(PermQuery), h.workspace)
}

func (h *Handler) registerReview(r gin.IRoutes, z *authz.Guard) {
	r.GET("/deployments/options", z.Require(PermList), h.options)
	r.GET("/deployments", z.Require(PermList), h.list)
	r.GET("/deployments/:id", z.Require(PermQuery), h.get)
	r.PUT("/deployments/:id/approval", z.Require(PermApprove), h.approve)
	r.POST("/deployments/:id/execute", z.Require(PermExecute), h.execute)
	r.POST("/deployments/:id/cancel", z.Require(PermCancel), h.cancel)
	r.GET("/deployments/:id/targets/:targetId", z.Require(PermQuery), h.target)
}

func (h *Handler) options(c *gin.Context) {
	httpx.OK(c, h.svc.Options())
}

func (h *Handler) list(c *gin.Context) {
	var f Filter
	if err := httpx.BindQuery(c, &f); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.List(c.Request.Context(), auth.Actor(c), f)
	httpx.Respond(c, res, err)
}

func (h *Handler) get(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Get(c.Request.Context(), id)
	httpx.Respond(c, res, err)
}

func (h *Handler) create(c *gin.Context) {
	var in Input
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Create(c.Request.Context(), auth.Actor(c), in)
	httpx.Respond(c, res, err)
}

func (h *Handler) update(c *gin.Context) {
	var in Input
	id, err := httpx.BindIDJSON(c, "id", &in)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Update(c.Request.Context(), auth.Actor(c), id, in)
	httpx.Respond(c, res, err)
}

func (h *Handler) execute(c *gin.Context) {
	var req httpx.Version
	id, err := httpx.BindIDJSON(c, "id", &req)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Respond(c, nil, h.svc.Execute(c.Request.Context(), auth.Actor(c), id, req.Version))
}

func (h *Handler) cancel(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Respond(c, nil, h.svc.Cancel(c.Request.Context(), auth.Actor(c), id))
}

type retryRequest struct {
	RequestKey string `json:"requestKey" binding:"required,uuid"`
}

func (h *Handler) retry(c *gin.Context) {
	var req retryRequest
	id, err := httpx.BindIDJSON(c, "id", &req)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Retry(c.Request.Context(), auth.Actor(c), id, req.RequestKey)
	httpx.Respond(c, res, err)
}

func (h *Handler) target(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	tid, err := httpx.ParamID(c, "targetId")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Target(c.Request.Context(), id, tid)
	httpx.Respond(c, res, err)
}

func (h *Handler) deviceTarget(c *gin.Context) {
	deviceID, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	id, err := httpx.ParamID(c, "targetId")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.TargetReference(c.Request.Context(), deviceID, id)
	httpx.Respond(c, res, err)
}

package fabric

import (
	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/httpx"
	"github.com/gatework/motor/internal/platform/page"
)

// Permission keys owned by fabric.
const (
	PermList    = "network:fabric:list"
	PermQuery   = "network:fabric:query"
	PermEdit    = "network:fabric:edit"
	PermCollect = "network:fabric:collect"
	PermPreview = "network:fabric:preview"
	PermApprove = "network:fabric:approve"
	PermExecute = "network:fabric:execute"
)

// Permissions returns the permission tree nodes fabric declares.
func Permissions() []authz.Permission {
	return authz.Resource("network", "network:fabric", "Fabric 管理", 7,
		authz.ActionList, authz.ActionQuery, authz.ActionEdit,
		authz.Action{Name: "collect", Label: "采集"}, authz.Action{Name: "preview", Label: "变更预览"},
		authz.Action{Name: "approve", Label: "审批变更"}, authz.Action{Name: "execute", Label: "变更执行"})
}

// Handler serves fabrics.
type Handler struct {
	svc *Service
}

// NewHandler returns the fabric handler.
func NewHandler(svc *Service) *Handler {
	return &Handler{svc: svc}
}

// Register mounts the fabric routes.
func (h *Handler) Register(r gin.IRoutes, z *authz.Guard) {
	r.GET("/fabrics", z.Require(PermList), h.list)
	r.POST("/fabrics", z.Require(PermEdit), h.create)
	r.GET("/fabrics/rules", z.Require(PermList), h.rules)
	r.POST("/fabrics/rules/preview", z.Require(PermEdit), h.previewRules)
	r.PUT("/fabrics/rules", z.Require(PermEdit), h.saveRules)
	r.GET("/fabrics/members", z.Require(PermList), h.members)
	r.PUT("/fabrics/members/:deviceId", z.Require(PermEdit), h.setMember)
	r.GET("/fabrics/endpoints", z.Require(PermQuery), h.endpoints)
	r.GET("/fabrics/collections/:collectionId", z.Require(PermQuery), h.collection)
	r.GET("/devices/:id/fabric-change-targets/:targetId", z.Require(PermQuery), h.deviceChangeTarget)
	r.GET("/fabrics/changes/:changeId", z.Require(PermQuery), h.change)
	r.PUT("/fabrics/changes/:changeId/approval", z.Require(PermApprove), h.approve)
	r.POST("/fabrics/changes/:changeId/execute", z.Require(PermExecute), h.execute)
	r.POST("/fabrics/changes/:changeId/cancel", z.Require(PermExecute), h.cancel)
	r.GET("/fabrics/:id", z.Require(PermQuery), h.get)
	r.PUT("/fabrics/:id", z.Require(PermEdit), h.update)
	r.DELETE("/fabrics/:id", z.Require(PermEdit), h.remove)
	r.GET("/fabrics/:id/nodes", z.Require(PermQuery), h.nodes)
	r.GET("/fabrics/:id/segments", z.Require(PermQuery), h.segments)
	r.GET("/fabrics/:id/vpc-groups", z.Require(PermQuery), h.vpcGroups)
	r.GET("/fabrics/:id/findings", z.Require(PermQuery), h.findings)
	r.GET("/fabrics/:id/assessments", z.Require(PermQuery), h.assessments)
	r.GET("/fabrics/:id/collections", z.Require(PermQuery), h.collections)
	r.POST("/fabrics/:id/collections", z.Require(PermCollect), h.collect)
	r.GET("/fabrics/:id/changes", z.Require(PermQuery), h.changes)
	r.POST("/fabrics/:id/changes", z.Require(PermPreview), h.createChange)
	r.POST("/fabrics/:id/change-candidates", z.Require(PermPreview), h.candidates)
}

func (h *Handler) list(c *gin.Context) {
	var f Filter
	if err := httpx.BindQuery(c, &f); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.List(c.Request.Context(), f)
	httpx.Respond(c, res, err)
}

func (h *Handler) get(c *gin.Context) {
	id, ok := paramID(c, "id")
	if !ok {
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
	id, ok := paramID(c, "id")
	if !ok {
		return
	}
	var in Input
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Update(c.Request.Context(), auth.Actor(c), id, in)
	httpx.Respond(c, res, err)
}

type versionQuery struct {
	Version int64 `form:"version" binding:"required,gt=0"`
}

func (h *Handler) remove(c *gin.Context) {
	id, ok := paramID(c, "id")
	if !ok {
		return
	}
	var q versionQuery
	if err := httpx.BindQuery(c, &q); err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Respond(c, nil, h.svc.Delete(c.Request.Context(), id, q.Version))
}

func (h *Handler) rules(c *gin.Context) {
	res, err := h.svc.Rules(c.Request.Context())
	httpx.Respond(c, res, err)
}

func (h *Handler) previewRules(c *gin.Context) {
	var in PreviewInput
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.PreviewRules(c.Request.Context(), in)
	httpx.Respond(c, res, err)
}

func (h *Handler) saveRules(c *gin.Context) {
	var in RulesInput
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.SaveRules(c.Request.Context(), auth.Actor(c), in)
	httpx.Respond(c, res, err)
}

func (h *Handler) members(c *gin.Context) {
	var f MemberFilter
	if err := httpx.BindQuery(c, &f); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Members(c.Request.Context(), f)
	httpx.Respond(c, res, err)
}

func (h *Handler) setMember(c *gin.Context) {
	id, ok := paramID(c, "deviceId")
	if !ok {
		return
	}
	var in MemberInput
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.SetMember(c.Request.Context(), auth.Actor(c), id, in)
	httpx.Respond(c, res, err)
}

func (h *Handler) endpoints(c *gin.Context) {
	var f EndpointFilter
	if err := httpx.BindQuery(c, &f); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Endpoints(c.Request.Context(), f)
	httpx.Respond(c, res, err)
}

func (h *Handler) nodes(c *gin.Context) {
	id, ok := paramID(c, "id")
	if !ok {
		return
	}
	res, err := h.svc.Nodes(c.Request.Context(), id)
	httpx.Respond(c, res, err)
}

func (h *Handler) segments(c *gin.Context) {
	id, ok := paramID(c, "id")
	if !ok {
		return
	}
	res, err := h.svc.Segments(c.Request.Context(), id)
	httpx.Respond(c, res, err)
}

func (h *Handler) vpcGroups(c *gin.Context) {
	id, ok := paramID(c, "id")
	if !ok {
		return
	}
	res, err := h.svc.VPCGroups(c.Request.Context(), id)
	httpx.Respond(c, res, err)
}

func (h *Handler) findings(c *gin.Context) {
	id, ok := paramID(c, "id")
	if !ok {
		return
	}
	var f FindingFilter
	if err := httpx.BindQuery(c, &f); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Findings(c.Request.Context(), id, f)
	httpx.Respond(c, res, err)
}

func (h *Handler) assessments(c *gin.Context) {
	id, q, ok := pagedID(c)
	if !ok {
		return
	}
	res, err := h.svc.Assessments(c.Request.Context(), id, q)
	httpx.Respond(c, res, err)
}

func (h *Handler) collections(c *gin.Context) {
	id, q, ok := pagedID(c)
	if !ok {
		return
	}
	res, err := h.svc.Collections(c.Request.Context(), id, q)
	httpx.Respond(c, res, err)
}

func (h *Handler) collect(c *gin.Context) {
	id, ok := paramID(c, "id")
	if !ok {
		return
	}
	var in CollectionInput
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.RequestCollection(c.Request.Context(), auth.Actor(c), id, in)
	httpx.Respond(c, res, err)
}

func (h *Handler) collection(c *gin.Context) {
	id, ok := paramID(c, "collectionId")
	if !ok {
		return
	}
	res, err := h.svc.Collection(c.Request.Context(), id)
	httpx.Respond(c, res, err)
}

func (h *Handler) changes(c *gin.Context) {
	id, q, ok := pagedID(c)
	if !ok {
		return
	}
	res, err := h.svc.Changes(c.Request.Context(), id, q)
	httpx.Respond(c, res, err)
}

func (h *Handler) candidates(c *gin.Context) {
	id, ok := paramID(c, "id")
	if !ok {
		return
	}
	var in ChangeSpec
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.ChangeCandidates(c.Request.Context(), id, in)
	httpx.Respond(c, res, err)
}

func (h *Handler) createChange(c *gin.Context) {
	id, ok := paramID(c, "id")
	if !ok {
		return
	}
	var in ChangeInput
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.CreateChange(c.Request.Context(), auth.Actor(c), id, in)
	httpx.Respond(c, res, err)
}

func (h *Handler) change(c *gin.Context) {
	id, ok := paramID(c, "changeId")
	if !ok {
		return
	}
	res, err := h.svc.Change(c.Request.Context(), id)
	httpx.Respond(c, res, err)
}

type versionRequest struct {
	Version int64 `json:"version" binding:"required,gt=0"`
}

func (h *Handler) execute(c *gin.Context) {
	id, ok := paramID(c, "changeId")
	if !ok {
		return
	}
	var req versionRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Respond(c, nil, h.svc.ExecuteChange(c.Request.Context(), auth.Actor(c), id, req.Version))
}

func (h *Handler) cancel(c *gin.Context) {
	id, ok := paramID(c, "changeId")
	if !ok {
		return
	}
	httpx.Respond(c, nil, h.svc.CancelChange(c.Request.Context(), auth.Actor(c), id))
}

// paramID parses a path ID, failing the request when it is invalid.
func paramID(c *gin.Context, name string) (int64, bool) {
	id, err := httpx.ParamID(c, name)
	if err != nil {
		httpx.Fail(c, err)
		return 0, false
	}
	return id, true
}

// pagedID parses the fabric ID and the page query.
func pagedID(c *gin.Context) (int64, page.Query, bool) {
	id, ok := paramID(c, "id")
	if !ok {
		return 0, page.Query{}, false
	}
	var q page.Query
	if err := httpx.BindQuery(c, &q); err != nil {
		httpx.Fail(c, err)
		return 0, page.Query{}, false
	}
	return id, q, true
}

func (h *Handler) deviceChangeTarget(c *gin.Context) {
	deviceID, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	targetID, err := httpx.ParamID(c, "targetId")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	id, err := h.svc.ChangeForTarget(c.Request.Context(), deviceID, targetID)
	httpx.Respond(c, id, err)
}

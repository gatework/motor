package device

import (
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/csvx"
	"github.com/gatework/motor/internal/platform/httpx"
)

// Permission keys owned by device.
const (
	PermNetwork = "network"

	PermList            = "network:device:list"
	PermQuery           = "network:device:query"
	PermEdit            = "network:device:edit"
	PermSync            = "network:device:sync"
	PermExport          = "network:device:export"
	PermConnection      = "network:device:connection"
	PermConfirmIdentity = "network:device:confirm-identity"

	PermGroupList   = "network:device-group:list"
	PermGroupCreate = "network:device-group:create"
	PermGroupEdit   = "network:device-group:edit"
	PermGroupRemove = "network:device-group:remove"
)

// Permissions returns the permission tree nodes device declares, including
// the "network" module root other network packages hang under.
func Permissions() []authz.Permission {
	out := []authz.Permission{{Key: PermNetwork, Name: "网络运维", Sort: 10}}
	out = append(out, authz.Resource(PermNetwork, "network:device", "设备台账", 1,
		authz.ActionList, authz.ActionQuery, authz.ActionEdit,
		authz.Action{Name: "sync", Label: "同步"}, authz.ActionExport,
		authz.Action{Name: "connection", Label: "连接设置"}, authz.Action{Name: "confirm-identity", Label: "核验设备身份"})...)
	out = append(out, authz.Resource(PermNetwork, "network:device-group", "设备分组", 2,
		authz.ActionList, authz.ActionCreate, authz.ActionEdit, authz.ActionRemove)...)
	return out
}

// Handler serves the device inventory.
type Handler struct {
	devices *Service
	groups  *Groups
	syncer  *Syncer
}

// NewHandler returns the device handler.
func NewHandler(devices *Service, groups *Groups, syncer *Syncer) *Handler {
	return &Handler{devices: devices, groups: groups, syncer: syncer}
}

// Register mounts the device routes.
func (h *Handler) Register(r gin.IRoutes, z *authz.Guard) {
	r.GET("/devices", z.Require(PermList), h.list)
	r.GET("/devices/options", z.Require(PermList), h.options)
	r.GET("/devices/export", z.Require(PermExport), h.export)
	r.GET("/devices/sync", z.Require(PermList), h.syncStatus)
	r.POST("/devices/sync", z.Require(PermSync), h.requestSync)
	r.PUT("/devices/group", z.Require(PermEdit), h.assignGroup)
	r.GET("/devices/:id", z.Require(PermQuery), h.get)
	r.PUT("/devices/:id", z.Require(PermEdit), h.update)
	r.POST("/devices/:id/confirm-identity", z.Require(PermConfirmIdentity), h.confirmIdentity)

	r.GET("/device-groups", z.Require(PermGroupList), h.groupTree)
	r.POST("/device-groups", z.Require(PermGroupCreate), h.createGroup)
	r.PUT("/device-groups/:id", z.Require(PermGroupEdit), h.updateGroup)
	r.DELETE("/device-groups/:id", z.Require(PermGroupRemove), h.deleteGroup)
}

func (h *Handler) list(c *gin.Context) {
	var f Filter
	if err := httpx.BindQuery(c, &f); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.devices.List(c.Request.Context(), f)
	httpx.Respond(c, res, err)
}

func (h *Handler) options(c *gin.Context) {
	res, err := h.devices.Options(c.Request.Context())
	httpx.Respond(c, res, err)
}

func (h *Handler) get(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	d, err := h.devices.Get(c.Request.Context(), id)
	httpx.Respond(c, d, err)
}

func (h *Handler) update(c *gin.Context) {
	var in Update
	id, err := httpx.BindIDJSON(c, "id", &in)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	d, err := h.devices.Update(c.Request.Context(), auth.Actor(c), id, in)
	httpx.Respond(c, d, err)
}

func (h *Handler) confirmIdentity(c *gin.Context) {
	var in IdentityConfirmation
	id, err := httpx.BindIDJSON(c, "id", &in)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	d, err := h.devices.ConfirmIdentity(c.Request.Context(), auth.Actor(c), id, in)
	httpx.Respond(c, d, err)
}

func (h *Handler) assignGroup(c *gin.Context) {
	var req GroupAssignment
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	n, err := h.devices.AssignGroup(c.Request.Context(), auth.Actor(c), req)
	httpx.Respond(c, gin.H{"updated": n}, err)
}

func (h *Handler) export(c *gin.Context) {
	var f Filter
	if err := httpx.BindQuery(c, &f); err != nil {
		httpx.Fail(c, err)
		return
	}
	rows, err := h.devices.All(c.Request.Context(), f)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	out := make([][]string, 0, len(rows))
	for _, d := range rows {
		group := ""
		if d.GroupID != nil {
			group = strconv.FormatInt(*d.GroupID, 10)
		}
		out = append(out, []string{
			d.IP, d.Name, d.Hostname, d.Vendor, d.Model, d.OS, d.OSVersion, d.Serial,
			d.Role, d.Type, string(d.Status), group, d.Location, d.Owner,
			strings.Join(d.Tags, ";"), formatTime(d.LastSyncedAt),
		})
	}
	header := []string{"IP", "名称", "主机名", "厂商", "型号", "系统", "系统版本", "序列号",
		"角色", "类型", "状态", "分组ID", "位置", "负责人", "标签", "最近同步"}
	if err := csvx.Download(c, "devices", header, out); err != nil {
		httpx.Logger(c).ErrorContext(c.Request.Context(), "device export interrupted", "error", err)
	}
}

func (h *Handler) syncStatus(c *gin.Context) {
	st, err := h.syncer.Status(c.Request.Context())
	httpx.Respond(c, st, err)
}

func (h *Handler) requestSync(c *gin.Context) {
	st, err := h.syncer.Request(c.Request.Context(), auth.Actor(c))
	httpx.Respond(c, st, err)
}

func (h *Handler) groupTree(c *gin.Context) {
	tree, err := h.groups.Tree(c.Request.Context())
	httpx.Respond(c, tree, err)
}

func (h *Handler) createGroup(c *gin.Context) {
	var in GroupInput
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	g, err := h.groups.Create(c.Request.Context(), auth.Actor(c), in)
	httpx.Respond(c, g, err)
}

func (h *Handler) updateGroup(c *gin.Context) {
	var in GroupInput
	id, err := httpx.BindIDJSON(c, "id", &in)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	group, err := h.groups.Update(c.Request.Context(), auth.Actor(c), id, in)
	httpx.Respond(c, group, err)
}

func (h *Handler) deleteGroup(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Respond(c, nil, h.groups.Delete(c.Request.Context(), id))
}

func formatTime(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.Format(time.DateTime)
}

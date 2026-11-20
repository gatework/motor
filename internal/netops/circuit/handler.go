package circuit

import (
	"strconv"

	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/csvx"
	"github.com/gatework/motor/internal/platform/httpx"
)

// Permission keys owned by circuit.
const (
	PermList    = "network:circuit:list"
	PermQuery   = "network:circuit:query"
	PermCreate  = "network:circuit:create"
	PermEdit    = "network:circuit:edit"
	PermRemove  = "network:circuit:remove"
	PermExport  = "network:circuit:export"
	PermTraffic = "network:circuit:traffic"
)

// Permissions returns the permission tree nodes circuit declares.
func Permissions() []authz.Permission {
	return authz.Resource("network", "network:circuit", "专线管理", 3,
		authz.ActionList, authz.ActionQuery, authz.ActionCreate, authz.ActionEdit, authz.ActionRemove,
		authz.ActionExport, authz.Action{Name: "traffic", Label: "流量"})
}

// Handler serves circuits.
type Handler struct {
	circuits *Service
}

// NewHandler returns the circuit handler.
func NewHandler(circuits *Service) *Handler {
	return &Handler{circuits: circuits}
}

// Register mounts the circuit routes.
func (h *Handler) Register(r gin.IRoutes, z *authz.Guard) {
	r.GET("/circuits", z.Require(PermList), h.list)
	r.GET("/circuits/options", z.Require(PermList), h.options)
	r.GET("/circuits/export", z.Require(PermExport), h.export)
	r.GET("/circuits/:id", z.Require(PermQuery), h.get)
	r.GET("/circuits/:id/traffic", z.Require(PermTraffic), h.traffic)
	r.POST("/circuits", z.Require(PermCreate), h.create)
	r.PUT("/circuits/:id", z.Require(PermEdit), h.update)
	r.DELETE("/circuits/:id", z.Require(PermRemove), h.remove)
	r.GET("/zabbix/hosts", z.Require(PermEdit), h.zabbixHosts)
	r.GET("/zabbix/hosts/:hostId/items", z.Require(PermEdit), h.zabbixItems)
}

func (h *Handler) list(c *gin.Context) {
	var f Filter
	if err := httpx.BindQuery(c, &f); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.circuits.List(c.Request.Context(), f)
	httpx.Respond(c, res, err)
}

func (h *Handler) options(c *gin.Context) {
	res, err := h.circuits.Options(c.Request.Context())
	httpx.Respond(c, res, err)
}

func (h *Handler) get(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.circuits.Get(c.Request.Context(), id)
	httpx.Respond(c, res, err)
}

func (h *Handler) create(c *gin.Context) {
	var in Input
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.circuits.Create(c.Request.Context(), auth.Actor(c), in)
	httpx.Respond(c, res, err)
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
	res, err := h.circuits.Update(c.Request.Context(), auth.Actor(c), id, in)
	httpx.Respond(c, res, err)
}

type versionQuery struct {
	Version int64 `form:"version" binding:"required,gt=0"`
}

func (h *Handler) remove(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var q versionQuery
	if err := httpx.BindQuery(c, &q); err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Respond(c, nil, h.circuits.Delete(c.Request.Context(), id, q.Version))
}

type trafficQuery struct {
	Period string `form:"period" binding:"required,oneof=1h 6h 24h 7d"`
}

func (h *Handler) traffic(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var q trafficQuery
	if err := httpx.BindQuery(c, &q); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.circuits.Traffic(c.Request.Context(), id, q.Period)
	httpx.Respond(c, res, err)
}

func (h *Handler) zabbixHosts(c *gin.Context) {
	res, err := h.circuits.ZabbixHosts(c.Request.Context(), c.Query("keyword"))
	httpx.Respond(c, res, err)
}

func (h *Handler) zabbixItems(c *gin.Context) {
	hostID := c.Param("hostId")
	if _, err := strconv.ParseUint(hostID, 10, 64); err != nil {
		httpx.Fail(c, apperr.ErrInvalid.WithMessage("hostId 必须是数字"))
		return
	}
	res, err := h.circuits.ZabbixItems(c.Request.Context(), hostID, c.Query("keyword"))
	httpx.Respond(c, res, err)
}

func (h *Handler) export(c *gin.Context) {
	var f Filter
	if err := httpx.BindQuery(c, &f); err != nil {
		httpx.Fail(c, err)
		return
	}
	rows, err := h.circuits.All(c.Request.Context(), f)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	out := make([][]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, []string{
			r.CircuitNo, r.Name, r.Provider, r.Category, r.Purpose, string(r.Status),
			optInt(r.BandwidthMbps), r.Region, r.Organization, r.ContractNo,
			optDate(r.InstalledOn), optDate(r.ExpiresOn), r.Payer, optStr(r.Fee), r.Currency, r.BillingCycle,
			r.A.Name, r.A.Interface, optStr(r.A.IP), r.Z.Name, r.Z.Interface, optStr(r.Z.IP),
		})
	}
	header := []string{"编号", "名称", "运营商", "类型", "用途", "状态", "带宽(Mbps)", "区域", "组织", "合同号",
		"开通日期", "到期日期", "付费方", "费用", "币种", "计费周期",
		"A端名称", "A端接口", "A端IP", "Z端名称", "Z端接口", "Z端IP"}
	if err := csvx.Download(c, "circuits", header, out); err != nil {
		httpx.Logger(c).ErrorContext(c.Request.Context(), "circuit export interrupted", "error", err)
	}
}

func optInt(v *int) string {
	if v == nil {
		return ""
	}
	return strconv.Itoa(*v)
}

func optStr(v *string) string {
	if v == nil {
		return ""
	}
	return *v
}

func optDate(v *Date) string {
	if v == nil {
		return ""
	}
	return v.String()
}

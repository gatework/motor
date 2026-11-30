package firewall

import (
	"context"

	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/httpx"
	"github.com/gatework/motor/internal/platform/page"
)

// Permission keys owned by firewall.
const (
	PermList    = "network:firewall:list"    // browse firewalls, snapshots, objects, imports, collections
	PermQuery   = "network:firewall:query"   // access requests and their analyses
	PermImport  = "network:firewall:import"  // upload configurations
	PermEdit    = "network:firewall:edit"    // domains, instances, protection settings
	PermDesign  = "network:firewall:design"  // design drafts
	PermCollect = "network:firewall:collect" // log in to and capture from devices
	PermOnboard = "network:firewall:onboard" // discover and onboard appliances, clusters and switchovers
)

// Permissions returns the permission tree nodes firewall declares.
func Permissions() []authz.Permission {
	return authz.Resource("network", "network:firewall", "防火墙", 6,
		authz.ActionList, authz.Action{Name: "query", Label: "策略查询"}, authz.Action{Name: "import", Label: "导入配置"},
		authz.ActionEdit, authz.Action{Name: "design", Label: "策略设计"}, authz.Action{Name: "collect", Label: "采集配置"},
		authz.Action{Name: "onboard", Label: "纳管与主备"})
}

// Handler serves the firewall API.
type Handler struct {
	svc *Service
}

// NewHandler returns the firewall handler.
func NewHandler(svc *Service) *Handler {
	return &Handler{svc: svc}
}

// Register mounts the firewall routes.
func (h *Handler) Register(r gin.IRoutes, z *authz.Guard) {
	list, edit := z.Require(PermList), z.Require(PermEdit)
	r.GET("/firewalls/options", list, h.options)
	r.GET("/firewalls/domains", list, h.domains)
	r.POST("/firewalls/domains", edit, h.createDomain)
	r.PUT("/firewalls/domains/:id", edit, h.updateDomain)
	r.DELETE("/firewalls/domains/:id", edit, h.deleteDomain)

	r.GET("/firewalls/instances", list, h.instances)
	r.POST("/firewalls/instances", edit, h.createInstance(z))
	r.GET("/firewalls/instances/:id", list, h.instance)
	r.PUT("/firewalls/instances/:id", edit, h.updateInstance)
	r.DELETE("/firewalls/instances/:id", edit, h.deleteInstance)
	r.GET("/firewalls/instances/:id/settings", list, h.coverage)
	r.PUT("/firewalls/instances/:id/settings", edit, h.saveSettings)
	r.GET("/firewalls/instances/:id/coverage", list, h.coverage)
	r.GET("/firewalls/instances/:id/snapshots", list, h.snapshots)
	r.GET("/firewalls/instances/:id/imports", list, h.imports)
	r.POST("/firewalls/instances/:id/imports", z.Require(PermImport), h.createImport)

	r.GET("/firewalls/imports/:id", list, h.importJob)
	r.POST("/firewalls/imports/:id/cancel", z.Require(PermImport), h.cancelImport)

	r.GET("/firewalls/collections", list, h.collections)
	r.POST("/firewalls/collections", z.Require(PermCollect), h.createCollection)
	r.GET("/firewalls/collections/:id", list, h.collection)
	r.POST("/firewalls/collections/:id/cancel", z.Require(PermCollect), h.cancelCollection)

	r.GET("/firewalls/snapshots/:id", list, h.snapshot)
	r.GET("/firewalls/snapshots/:id/objects/:kind", list, h.objects)
	r.GET("/firewalls/objects/:id", list, h.object)
	r.GET("/firewalls/objects/:id/references", list, h.references)

	h.registerAppliances(r, z)
	h.registerQuery(r, z)
	h.registerLifecycle(r, z)
}

func (h *Handler) options(c *gin.Context) { httpx.OK(c, h.svc.Options()) }

// byID binds the :id parameter and responds with fn's result.
func byID[T any](c *gin.Context, fn func(ctx context.Context, id int64) (T, error)) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := fn(c.Request.Context(), id)
	httpx.Respond(c, res, err)
}

// withBody binds the :id parameter and a JSON body, then responds with
// fn's result.
func withBody[In, Out any](c *gin.Context, fn func(ctx context.Context, id int64, in In) (Out, error)) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var in In
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := fn(c.Request.Context(), id, in)
	httpx.Respond(c, res, err)
}

// create binds a JSON body and responds with fn's result.
func create[In, Out any](c *gin.Context, fn func(ctx context.Context, in In) (Out, error)) {
	var in In
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := fn(c.Request.Context(), in)
	httpx.Respond(c, res, err)
}

// listBy binds a query and responds with fn's result.
func listBy[Q, Out any](c *gin.Context, fn func(ctx context.Context, q Q) (Out, error)) {
	var q Q
	if err := httpx.BindQuery(c, &q); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := fn(c.Request.Context(), q)
	httpx.Respond(c, res, err)
}

type versionQuery struct {
	Version int64 `form:"version" binding:"required,gt=0"`
}

// removeVersioned binds :id and ?version= and calls fn.
func removeVersioned(c *gin.Context, fn func(ctx context.Context, id, version int64) error) {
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
	httpx.Respond(c, nil, fn(c.Request.Context(), id, q.Version))
}

func (h *Handler) domains(c *gin.Context) {
	res, err := h.svc.Domains(c.Request.Context())
	httpx.Respond(c, res, err)
}

func (h *Handler) createDomain(c *gin.Context) { create(c, h.svc.CreateDomain) }

func (h *Handler) updateDomain(c *gin.Context) { withBody(c, h.svc.UpdateDomain) }

func (h *Handler) deleteDomain(c *gin.Context) { removeVersioned(c, h.svc.DeleteDomain) }

func (h *Handler) instances(c *gin.Context) { listBy(c, h.svc.Instances) }

func (h *Handler) instance(c *gin.Context) { byID(c, h.svc.Instance) }

func (h *Handler) createInstance(z *authz.Guard) gin.HandlerFunc {
	return func(c *gin.Context) {
		actor := auth.Actor(c)
		create(c, func(ctx context.Context, in InstanceInput) (Instance, error) {
			if in.DeviceID > 0 || in.ManagementIP != "" {
				allowed, err := z.Allowed(ctx, actor, PermOnboard)
				if err != nil {
					return Instance{}, err
				}
				in.onlyManaged = !allowed
			}
			return h.svc.CreateInstance(ctx, actor, in)
		})
	}
}

func (h *Handler) updateInstance(c *gin.Context) {
	actor := auth.Actor(c)
	withBody(c, func(ctx context.Context, id int64, in InstanceUpdate) (Instance, error) {
		return h.svc.UpdateInstance(ctx, actor, id, in)
	})
}

func (h *Handler) deleteInstance(c *gin.Context) { removeVersioned(c, h.svc.DeleteInstance) }

func (h *Handler) coverage(c *gin.Context) { byID(c, h.svc.Coverage) }

func (h *Handler) saveSettings(c *gin.Context) {
	actor := auth.Actor(c)
	withBody(c, func(ctx context.Context, id int64, in Settings) (Coverage, error) {
		return h.svc.SaveSettings(ctx, actor, id, in)
	})
}

func (h *Handler) snapshots(c *gin.Context) { byIDQuery(c, h.svc.Snapshots) }

func (h *Handler) imports(c *gin.Context) { byIDQuery(c, h.svc.Imports) }

func (h *Handler) createImport(c *gin.Context) {
	actor := auth.Actor(c)
	withBody(c, func(ctx context.Context, id int64, in ImportInput) (Import, error) {
		return h.svc.CreateImport(ctx, actor, id, in)
	})
}

func (h *Handler) importJob(c *gin.Context) { byID(c, h.svc.Import) }

func (h *Handler) cancelImport(c *gin.Context) {
	byID(c, func(ctx context.Context, id int64) (any, error) { return nil, h.svc.CancelImport(ctx, id) })
}

func (h *Handler) collections(c *gin.Context) {
	actor := auth.Actor(c)
	listBy(c, func(ctx context.Context, f CollectionFilter) (page.Result[Collection], error) {
		return h.svc.Collections(ctx, actor, f)
	})
}

func (h *Handler) createCollection(c *gin.Context) {
	actor := auth.Actor(c)
	create(c, func(ctx context.Context, in CollectionInput) (Collection, error) {
		return h.svc.CreateCollection(ctx, actor, in)
	})
}

func (h *Handler) collection(c *gin.Context) { byID(c, h.svc.Collection) }

func (h *Handler) cancelCollection(c *gin.Context) {
	byID(c, func(ctx context.Context, id int64) (any, error) { return nil, h.svc.CancelCollection(ctx, id) })
}

func (h *Handler) snapshot(c *gin.Context) { byID(c, h.svc.Snapshot) }

func (h *Handler) objects(c *gin.Context) {
	kind := Kind(c.Param("kind"))
	byIDQuery(c, func(ctx context.Context, id int64, f ObjectFilter) (page.Result[Object], error) {
		return h.svc.Objects(ctx, id, kind, f)
	})
}

func (h *Handler) object(c *gin.Context) { byID(c, h.svc.Object) }

func (h *Handler) references(c *gin.Context) { byID(c, h.svc.References) }

// byIDQuery binds :id and a query.
func byIDQuery[Q, Out any](c *gin.Context, fn func(ctx context.Context, id int64, q Q) (Out, error)) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var q Q
	if err := httpx.BindQuery(c, &q); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := fn(c.Request.Context(), id, q)
	httpx.Respond(c, res, err)
}

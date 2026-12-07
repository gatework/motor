package firemon

import (
	"context"

	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/httpx"
	"github.com/gatework/motor/internal/platform/page"
)

// Permission keys owned by firemon.
const (
	PermList    = "network:firemon:list"    // browse instances, snapshots, objects, imports, collections
	PermQuery   = "network:firemon:query"   // access requests and their analyses
	PermImport  = "network:firemon:import"  // upload configurations
	PermEdit    = "network:firemon:edit"    // domains, instances, protection settings
	PermDesign  = "network:firemon:design"  // design drafts
	PermConfig  = "network:firemon:config"  // manage device configuration imports and schedules
	PermCollect = "network:firemon:collect" // log in to and capture from devices
	PermGovern  = "network:firemon:govern"  // manage risk checks and frozen exceptions
	PermOnboard = "network:firemon:onboard" // discover and onboard appliances, clusters and switchovers
)

// Permissions returns the permission tree nodes Firemon declares.
func Permissions() []authz.Permission {
	return authz.Resource("network", "network:firemon", "Firemon", 6,
		authz.ActionList, authz.Action{Name: "query", Label: "策略查询"}, authz.Action{Name: "import", Label: "导入配置"}, authz.Action{Name: "config", Label: "管理设备配置"},
		authz.ActionEdit, authz.Action{Name: "design", Label: "策略设计"}, authz.Action{Name: "collect", Label: "采集配置"},
		authz.Action{Name: "onboard", Label: "纳管与主备"}, authz.Action{Name: "govern", Label: "管理风险规则与例外"})
}

// Handler serves the Firemon API.
type Handler struct {
	svc *Service
}

// NewHandler returns the Firemon handler.
func NewHandler(svc *Service) *Handler {
	return &Handler{svc: svc}
}

// Register mounts the Firemon routes.
func (h *Handler) Register(r gin.IRoutes, z *authz.Guard) {
	list, edit := z.Require(PermList), z.Require(PermEdit)
	r.GET("/firemon/options", list, h.options)
	r.GET("/firemon/domains", list, h.domains)
	r.PUT("/firemon/domains/:id/ownership-routes", edit, func(c *gin.Context) { withBody(c, h.svc.setOwnershipRoutes) })
	r.POST("/firemon/domains", edit, h.createDomain)
	r.PUT("/firemon/domains/:id", edit, h.updateDomain)
	r.DELETE("/firemon/domains/:id", edit, h.deleteDomain)

	r.GET("/firemon/instances", list, h.instances)
	r.POST("/firemon/instances", edit, h.createInstance(z))
	r.GET("/firemon/instances/:id", list, h.instance)
	r.PUT("/firemon/instances/:id", edit, h.updateInstance)
	r.DELETE("/firemon/instances/:id", edit, h.deleteInstance)
	r.GET("/firemon/instances/:id/settings", list, h.coverage)
	r.PUT("/firemon/instances/:id/settings", edit, h.saveSettings)
	r.GET("/firemon/instances/:id/coverage", list, h.coverage)
	r.GET("/firemon/instances/:id/snapshots", list, h.snapshots)
	r.GET("/firemon/instances/:id/imports", list, h.imports)
	r.POST("/firemon/instances/:id/imports", z.Require(PermImport), h.createImport)

	r.GET("/firemon/imports/:id", list, h.importJob)
	r.POST("/firemon/imports/:id/cancel", z.Require(PermImport), h.cancelImport)

	r.GET("/firemon/collections", list, h.collections)
	r.POST("/firemon/collections", z.Require(PermCollect), h.createCollection)
	r.GET("/firemon/collections/:id", list, h.collection)
	r.POST("/firemon/collections/:id/cancel", z.Require(PermCollect), h.cancelCollection)

	r.GET("/firemon/snapshots/:id", list, h.snapshot)
	r.GET("/firemon/snapshots/:id/objects/:kind", list, h.objects(z))
	r.GET("/firemon/objects/:id", list, h.object(z))
	r.GET("/firemon/objects/:id/references", list, h.references)

	r.GET("/firemon/snapshots/:id/relations", list, func(c *gin.Context) {
		id, err := httpx.ParamID(c, "id")
		if err != nil {
			httpx.Fail(c, err)
			return
		}
		listBy(c, func(ctx context.Context, q page.Query) (page.Result[ObjectRef], error) {
			return h.svc.snapshotRelations(ctx, id, q)
		})
	})
	r.GET("/firemon/snapshots/:id/source", list, z.Require(PermQuery), func(c *gin.Context) { byID(c, h.svc.source) })
	r.POST("/firemon/instances/:id/import-preview", z.Require(PermImport), func(c *gin.Context) { withBody(c, h.svc.previewImport) })

	h.registerAppliances(r, z)
	h.registerQuery(r, z)
	h.registerLifecycle(r, z)
	h.registerGovernance(r, z)
	h.registerCollectionSchedules(r, z)
	h.registerConfigurationRecords(r, z)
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
	var in In
	id, err := httpx.BindIDJSON(c, "id", &in)
	if err != nil {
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

// removeVersioned binds :id and ?version= and calls fn.
func removeVersioned(c *gin.Context, fn func(ctx context.Context, id, version int64) error) {
	var q httpx.Version
	id, err := httpx.BindIDQuery(c, "id", &q)
	if err != nil {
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

func (h *Handler) objects(z *authz.Guard) gin.HandlerFunc {
	return func(c *gin.Context) {
		kind := Kind(c.Param("kind"))
		byIDQuery(c, func(ctx context.Context, id int64, f ObjectFilter) (page.Result[Object], error) {
			if f.WithEvidence {
				allowed, err := z.Allowed(ctx, auth.Actor(c), PermQuery)
				if err != nil {
					return page.Result[Object]{}, err
				}
				if !allowed {
					return page.Result[Object]{}, apperr.ErrForbidden
				}
			}
			return h.svc.Objects(ctx, id, kind, f)
		})
	}
}

func (h *Handler) object(z *authz.Guard) gin.HandlerFunc {
	return func(c *gin.Context) {
		byID(c, func(ctx context.Context, id int64) (Object, error) {
			obj, err := h.svc.Object(ctx, id)
			if err != nil {
				return Object{}, err
			}
			allowed, err := z.Allowed(ctx, auth.Actor(c), PermQuery)
			if !allowed {
				obj.Evidence = nil
			}
			return obj, err
		})
	}
}

func (h *Handler) references(c *gin.Context) { byID(c, h.svc.References) }

// byIDQuery binds :id and a query.
func byIDQuery[Q, Out any](c *gin.Context, fn func(ctx context.Context, id int64, q Q) (Out, error)) {
	var q Q
	id, err := httpx.BindIDQuery(c, "id", &q)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := fn(c.Request.Context(), id, q)
	httpx.Respond(c, res, err)
}

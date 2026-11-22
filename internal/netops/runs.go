package netops

import (
	"context"
	"errors"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/httpx"
	"github.com/gatework/motor/internal/platform/page"
)

// runSummary identifies a domain run by its kind and local ID.
type runSummary struct {
	Kind       string     `json:"kind"`
	ID         int64      `json:"id"`
	Status     string     `json:"status"`
	CreatedAt  time.Time  `json:"createdAt"`
	FinishedAt *time.Time `json:"finishedAt"`
}

// listRuns shows the authenticated operator's own work across domains.
func (n *Module) listRuns(guard *authz.Guard) gin.HandlerFunc {
	return func(c *gin.Context) {
		var q struct {
			page.Query
			Kind   string `form:"kind"`
			Status string `form:"status"`
		}
		if err := httpx.BindQuery(c, &q); err != nil {
			httpx.Fail(c, err)
			return
		}
		actor := auth.Actor(c)
		ctx := c.Request.Context()
		var kinds []string
		for kind, definition := range n.runKinds {
			allowed, err := guard.Allowed(ctx, actor, definition.read)
			if err != nil {
				httpx.Fail(c, err)
				return
			}
			if allowed {
				kinds = append(kinds, kind)
			}
		}
		db := n.db.WithContext(ctx).Table("netops_runs").Where("actor_id = ? AND kind IN ?", actor, kinds)
		if q.Kind != "" {
			db = db.Where("kind = ?", q.Kind)
		}
		if q.Status != "" {
			db = db.Where("status = ?", q.Status)
		}
		result, err := database.Paginate[runSummary](db.Order("created_at DESC, kind, id DESC"), q.Query)
		httpx.Respond(c, result, err)
	}
}

type runKind struct {
	read             string
	cancelPermission string
	cancel           func(context.Context, int64, int64) error
}

type runEvent struct {
	ID         int64     `json:"id"`
	Status     string    `json:"status"`
	RecordedAt time.Time `json:"recordedAt"`
}

func (n *Module) registerRuns(r gin.IRoutes, guard *authz.Guard) {
	r.GET("/runs", guard.Require("network:run:list"), n.listRuns(guard))
	for kind, definition := range n.runKinds {
		path := "/runs/" + kind + "/:id"
		r.GET(path, guard.Require(definition.read), n.runHandler(kind, nil))
		if definition.cancel != nil {
			r.POST(path+"/cancel", guard.Require(definition.read), guard.Require(definition.cancelPermission), n.runHandler(kind, definition.cancel))
		}
	}
}

func (n *Module) runHandler(kind string, cancel func(context.Context, int64, int64) error) gin.HandlerFunc {
	return func(c *gin.Context) {
		id, err := httpx.ParamID(c, "id")
		if err != nil {
			httpx.Fail(c, err)
			return
		}
		actor := auth.Actor(c)
		ctx := c.Request.Context()
		db := n.db.WithContext(ctx)
		var run runSummary
		err = db.Table("netops_runs").Where("kind = ? AND id = ? AND actor_id = ?", kind, id, actor).Take(&run).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			httpx.Fail(c, apperr.ErrNotFound)
			return
		}
		if err != nil {
			httpx.Fail(c, err)
			return
		}
		if cancel != nil {
			httpx.Respond(c, nil, cancel(ctx, actor, id))
			return
		}
		events := []runEvent{}
		if err := db.Table("netops_run_events").Where("kind = ? AND run_id = ?", kind, id).Order("id").Find(&events).Error; err != nil {
			httpx.Fail(c, err)
			return
		}
		httpx.OK(c, struct {
			runSummary
			Events []runEvent `json:"events"`
		}{run, events})
	}
}

package deploy

import (
	"context"
	"fmt"

	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/httpx"
	"github.com/gatework/motor/internal/platform/page"
)

// ReviewActor identifies an operator in the review history.
type ReviewActor struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
	Name     string `json:"name"`
}

// ReviewPage includes the plan and event evidence for a single page of scoped
// orders. Full target output and command receipts are opened separately.
type ReviewPage struct {
	page.Result[Detail]
	Actors           []ReviewActor `json:"actors"`
	ExecutionEnabled bool          `json:"executionEnabled"`
}

func (s *Service) reviewPage(ctx context.Context, actor int64, f Filter) (ReviewPage, error) {
	orders, err := s.List(ctx, actor, f)
	if err != nil {
		return ReviewPage{}, err
	}
	result := ReviewPage{Result: page.Map(orders, func(d Deployment) Detail { return Detail{Deployment: d, Targets: []Target{}, Events: []Event{}} }), ExecutionEnabled: s.Enabled(), Actors: []ReviewActor{}}
	if len(orders.List) == 0 {
		return result, nil
	}
	byID := make(map[int64]*Detail, len(orders.List))
	ids := make([]int64, 0, len(orders.List))
	actors := make(map[int64]bool)
	for i := range result.List {
		d := &result.List[i]
		byID[d.ID] = d
		ids = append(ids, d.ID)
		actors[d.CreatedBy] = true
		if d.ApprovedBy != nil {
			actors[*d.ApprovedBy] = true
		}
	}
	db := s.db.WithContext(ctx)
	var targets []Target
	if err := db.Omit("output").Where("deployment_id IN ?", ids).Order("deployment_id,id").Find(&targets).Error; err != nil {
		return ReviewPage{}, fmt.Errorf("deploy: review targets: %w", err)
	}
	for _, t := range targets {
		d := byID[t.DeploymentID]
		d.Targets = append(d.Targets, t)
	}
	var events []Event
	if err := db.Where("deployment_id IN ?", ids).Order("deployment_id,id").Find(&events).Error; err != nil {
		return ReviewPage{}, fmt.Errorf("deploy: review events: %w", err)
	}
	for _, e := range events {
		d := byID[e.DeploymentID]
		d.Events = append(d.Events, e)
		if e.ActorID != nil {
			actors[*e.ActorID] = true
		}
	}
	actorIDs := make([]int64, 0, len(actors))
	for id := range actors {
		actorIDs = append(actorIDs, id)
	}
	if err := db.Table("users").Select("id", "username", "name").Where("id IN ?", actorIDs).Order("id").Find(&result.Actors).Error; err != nil {
		return ReviewPage{}, fmt.Errorf("deploy: review actors: %w", err)
	}
	return result, nil
}

func (h *Handler) workspace(c *gin.Context) {
	var f Filter
	if err := httpx.BindQuery(c, &f); err != nil {
		httpx.Fail(c, err)
		return
	}
	result, err := h.svc.reviewPage(c.Request.Context(), auth.Actor(c), f)
	httpx.Respond(c, result, err)
}

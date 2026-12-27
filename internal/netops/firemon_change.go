package netops

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"gorm.io/gorm"

	"github.com/gin-gonic/gin"

	"github.com/gatework/netops/v2/failure"

	"github.com/gatework/motor/internal/netops/deploy"
	"github.com/gatework/motor/internal/netops/firemon"
	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/httpx"
)

func (n *Module) prepareFiremonChange(c *gin.Context) {
	var in struct {
		SourceOrderID       *int64 `json:"sourceOrderId" binding:"omitempty,gt=0"`
		BatchID             string `json:"batchId" binding:"omitempty,uuid"`
		RowKey              string `json:"rowKey" binding:"max=128"`
		AcceptModifications bool   `json:"acceptModifications"`
		Version             int64  `json:"version" binding:"required,gt=0"`
		InstanceID          int64  `json:"instanceId" binding:"required,gt=0"`
		RequestKey          string `json:"requestKey" binding:"required,uuid"`
		Title               string `json:"title" binding:"required,max=200"`
	}
	id, err := httpx.BindIDJSON(c, "id", &in)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	ctx := c.Request.Context()
	actor := auth.Actor(c)
	change, err := n.firemon.ReviewedChange(ctx, actor, id, in.Version, in.InstanceID)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	if err := change.BindSubmission(in.BatchID, in.RowKey, in.AcceptModifications); err != nil {
		httpx.Fail(c, err)
		return
	}
	if in.SourceOrderID != nil {
		prior, err := n.deployments.Get(ctx, *in.SourceOrderID)
		if err != nil {
			httpx.Fail(c, err)
			return
		}
		if prior.TemplateID != string(deploy.ManagedFiremonPolicy) || prior.CreatedBy != actor || prior.Status != deploy.StatusReturned || len(prior.Targets) != 1 || prior.Targets[0].Managed == nil {
			httpx.Fail(c, deploy.ErrNotFound)
			return
		}
		var source firemon.ReviewedChange
		if err := json.Unmarshal(prior.Targets[0].Managed.Parameters, &source); err != nil || source.InstanceID != in.InstanceID || (source.RowKey != "" && source.RowKey != in.RowKey) {
			httpx.Fail(c, apperr.ErrConflict.WithMessage("来源工单和当前需求行不匹配"))
			return
		}
	}
	profile := map[string]string{"hillstone": "hillstone", "paloalto": "palo_alto"}[change.Vendor]
	params, err := json.Marshal(change)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	result, err := n.deployments.CreateManaged(ctx, actor, in.RequestKey, in.Title, deploy.ManagedPlan{
		Kind: deploy.ManagedFiremonPolicy, SourceOrderID: in.SourceOrderID, DeviceID: change.DeviceID, Profile: profile,
		SourceID: id, SourceVersion: in.Version, Commands: change.Commands, Parameters: params,
	})
	httpx.Respond(c, result, err)
}

func (n *Module) retryFiremonChange(c *gin.Context) {
	var in struct {
		Version    int64  `json:"version" binding:"required,gt=0"`
		RequestKey string `json:"requestKey" binding:"required,uuid"`
	}
	id, err := httpx.BindIDJSON(c, "id", &in)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	ctx := c.Request.Context()
	actor := auth.Actor(c)
	src, err := n.deployments.RetryCandidate(ctx, actor, id, in.Version)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	plan := *src.Targets[0].Managed
	var original firemon.ReviewedChange
	if err := json.Unmarshal(plan.Parameters, &original); err != nil {
		httpx.Fail(c, apperr.ErrConflict)
		return
	}
	fresh, err := n.firemon.ReviewedChange(ctx, actor, plan.SourceID, plan.SourceVersion, original.InstanceID)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	if !sameReviewedChange(fresh, original, plan) || fresh.ModifiedRules > original.ModifiedRules {
		httpx.Fail(c, apperr.ErrConflict.WithMessage("设计依据已变化，请重新分析"))
		return
	}
	plan.RetryOfID = &id
	d, err := n.deployments.CreateManaged(ctx, actor, in.RequestKey, src.Title, plan)
	httpx.Respond(c, d, err)
}

func (n *Module) reconcileFiremonChange(c *gin.Context) {
	var in struct {
		Version int64 `json:"version" binding:"required,gt=0"`
	}
	id, err := httpx.BindIDJSON(c, "id", &in)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	err = n.deployments.ConfirmRecordedChange(c.Request.Context(), auth.Actor(c), id, in.Version, func(tx *gorm.DB, plan deploy.ManagedPlan, since time.Time) (int64, error) {
		var p firemon.ReviewedChange
		if err := json.Unmarshal(plan.Parameters, &p); err != nil || p.DeviceID != plan.DeviceID {
			return 0, apperr.ErrConflict
		}
		return firemon.VerifyCapturedResult(tx, p, since)
	})
	httpx.Respond(c, nil, err)
}

func sameReviewedChange(current, approved firemon.ReviewedChange, plan deploy.ManagedPlan) bool {
	return current.HA == approved.HA && current.PolicyContextID == approved.PolicyContextID && current.Vendor == approved.Vendor && current.DeviceID == plan.DeviceID && current.SnapshotID == approved.SnapshotID && current.Baseline == approved.Baseline && current.Expected == approved.Expected && slices.Equal(current.Commands, plan.Commands)
}

func (n *Module) checkFiremon(ctx context.Context, actor int64, plan deploy.ManagedPlan, sess deploy.ManagedSession) (deploy.CheckedOperation, error) {
	for _, key := range []string{firemon.PermDesign, deploy.PermCreate} {
		allowed, err := n.guard.Allowed(ctx, actor, key)
		if err != nil {
			return deploy.CheckedOperation{}, err
		}
		if !allowed {
			return deploy.CheckedOperation{}, apperr.ErrForbidden
		}
	}
	var approved firemon.ReviewedChange
	if err := json.Unmarshal(plan.Parameters, &approved); err != nil {
		return deploy.CheckedOperation{}, apperr.ErrConflict
	}
	current, err := n.firemon.ReviewedChange(ctx, actor, plan.SourceID, plan.SourceVersion, approved.InstanceID)
	if err != nil {
		return deploy.CheckedOperation{}, err
	}
	if !sameReviewedChange(current, approved, plan) {
		return deploy.CheckedOperation{}, apperr.ErrConflict
	}
	read := func(ctx context.Context, after bool) error {
		if err := n.firemon.CheckLiveRole(ctx, current, sess); err != nil {
			return err
		}
		text, err := sess.Config(ctx)
		if err != nil {
			return err
		}
		return n.firemon.CheckConfiguration(ctx, current, text, after)
	}
	if err := read(ctx, false); err != nil {
		return deploy.CheckedOperation{}, err
	}
	// Motor can assess PAN-OS state, but this worker cannot prove ownership
	// of both device-side locks. Fail before the runner records write intent.
	if current.Vendor == "paloalto" {
		return deploy.CheckedOperation{}, failure.New(failure.CodeUnsupported, "motor: shared candidate").Because("candidate_isolation")
	}
	return deploy.CheckedOperation{Write: sess.ExecuteScript, Verify: func(ctx context.Context) error { return read(ctx, true) }}, nil
}

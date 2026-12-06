package netops

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/netops/deploy"
	"github.com/gatework/motor/internal/netops/wireless"
	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/httpx"
	"github.com/gatework/wireless/action"
)

func registerWirelessActions(r gin.IRoutes, guard *authz.Guard, svc *wireless.Service, deployments *deploy.Service) {
	r.GET("/wireless/clients/:id/action-review", guard.Require(wireless.PermQuery), guard.Require(wireless.PermAction), func(c *gin.Context) {
		id, err := httpx.ParamID(c, "id")
		if err != nil {
			httpx.Fail(c, err)
			return
		}
		p, err := svc.PlanAction(c.Request.Context(), id, action.Kind(c.Query("kind")))
		httpx.Respond(c, p, err)
	})
	r.POST("/wireless/clients/:id/unblock-deployments", guard.Require(wireless.PermQuery), guard.Require(wireless.PermAction), guard.Require(deploy.PermCreate), func(c *gin.Context) {
		id, err := httpx.ParamID(c, "id")
		if err != nil {
			httpx.Fail(c, err)
			return
		}
		var in struct {
			wireless.ActionSubject
			RequestKey string `json:"requestKey" binding:"required,uuid"`
		}
		if err := httpx.BindJSON(c, &in); err != nil {
			httpx.Fail(c, err)
			return
		}
		ctx := c.Request.Context()
		p, err := svc.PlanAction(ctx, id, action.KindUnblock)
		if err != nil {
			httpx.Fail(c, err)
			return
		}
		if !p.Matches(in.ActionSubject) {
			httpx.Fail(c, wireless.ErrActionStale)
			return
		}
		params, err := json.Marshal(p.ActionSubject)
		if err != nil {
			httpx.Fail(c, fmt.Errorf("wireless: encode reviewed client: %w", err))
			return
		}
		d, err := deployments.CreateManaged(ctx, auth.Actor(c), in.RequestKey, "解除无线客户端封禁 "+p.MAC, deploy.ManagedPlan{
			Kind: "wireless-client", DeviceID: p.ControllerID, Profile: p.Profile, SourceID: p.ClientID, SourceVersion: p.ObservedAt.UnixMicro(), Commands: p.Commands, Parameters: params,
		})
		httpx.Respond(c, gin.H{"deploymentId": d.ID}, err)
	})
}

func checkWirelessAction(svc *wireless.Service, guard *authz.Guard) deploy.CheckOperation {
	return func(ctx context.Context, actor int64, plan deploy.ManagedPlan, session deploy.ManagedSession) (deploy.CheckedOperation, error) {
		for _, perm := range []string{wireless.PermAction, wireless.PermQuery, deploy.PermCreate} {
			allowed, err := guard.Allowed(ctx, actor, perm)
			if err != nil {
				return deploy.CheckedOperation{}, err
			}
			if !allowed {
				return deploy.CheckedOperation{}, apperr.ErrForbidden
			}
		}
		var subject wireless.ActionSubject
		if err := json.Unmarshal(plan.Parameters, &subject); err != nil {
			return deploy.CheckedOperation{}, wireless.ErrActionStale
		}
		p, err := svc.PlanAction(ctx, plan.SourceID, action.KindUnblock)
		if err != nil {
			return deploy.CheckedOperation{}, err
		}
		if !p.Matches(subject) || p.ObservedAt.UnixMicro() != plan.SourceVersion || p.ControllerID != plan.DeviceID || p.Profile != plan.Profile || !slices.Equal(p.Commands, plan.Commands) {
			return deploy.CheckedOperation{}, wireless.ErrActionStale
		}
		done, verify, err := p.CheckBefore(ctx, session.ReadResponse)
		if err != nil {
			return deploy.CheckedOperation{}, err
		}
		return deploy.CheckedOperation{Satisfied: done, Write: session.ExecuteScript, Verify: verify}, nil
	}
}

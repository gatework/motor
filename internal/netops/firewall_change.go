package netops

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/netops/deploy"
	"github.com/gatework/motor/internal/netops/firewall"
	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/httpx"
)

func (n *Module) prepareFirewallChange(c *gin.Context) {
	id, err := httpx.ParamID(c, "id")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var in struct {
		Version    int64  `json:"version" binding:"required,gt=0"`
		InstanceID int64  `json:"instanceId" binding:"required,gt=0"`
		RequestKey string `json:"requestKey" binding:"required,uuid"`
		Title      string `json:"title" binding:"required,max=200"`
	}
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	ctx := c.Request.Context()
	actor := auth.Actor(c)
	change, err := n.firewall.ReviewedChange(ctx, actor, id, in.Version, in.InstanceID)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	profile := map[string]string{"hillstone": "hillstone", "paloalto": "palo_alto"}[change.Vendor]
	params, err := json.Marshal(change)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	result, err := n.deployments.CreateManaged(ctx, actor, in.RequestKey, in.Title, deploy.ManagedPlan{Kind: "firewall-policy", DeviceID: change.DeviceID, Profile: profile, SourceID: id, SourceVersion: in.Version, Commands: change.Commands, Parameters: params})
	httpx.Respond(c, result, err)
}

func (n *Module) checkFirewall(ctx context.Context, actor int64, plan deploy.ManagedPlan, sess deploy.ManagedSession) (deploy.CheckedOperation, error) {
	for _, key := range []string{firewall.PermDesign, deploy.PermCreate} {
		allowed, err := n.guard.Allowed(ctx, actor, key)
		if err != nil {
			return deploy.CheckedOperation{}, err
		}
		if !allowed {
			return deploy.CheckedOperation{}, apperr.ErrForbidden
		}
	}
	var approved firewall.ReviewedChange
	if err := json.Unmarshal(plan.Parameters, &approved); err != nil {
		return deploy.CheckedOperation{}, apperr.ErrConflict
	}
	current, err := n.firewall.ReviewedChange(ctx, actor, plan.SourceID, plan.SourceVersion, approved.InstanceID)
	if err != nil {
		return deploy.CheckedOperation{}, err
	}
	if current.HA != approved.HA || current.PolicyContextID != approved.PolicyContextID || current.Vendor != approved.Vendor || current.DeviceID != plan.DeviceID || current.SnapshotID != approved.SnapshotID || current.Baseline != approved.Baseline || current.Expected != approved.Expected || !slices.Equal(current.Commands, plan.Commands) {
		return deploy.CheckedOperation{}, apperr.ErrConflict
	}
	read := func(ctx context.Context, after bool) error {
		if err := n.firewall.CheckLiveRole(ctx, current, sess); err != nil {
			return err
		}
		text, err := sess.Config(ctx)
		if err != nil {
			return err
		}
		return n.firewall.CheckConfiguration(ctx, current, text, after)
	}
	if err := read(ctx, false); err != nil {
		return deploy.CheckedOperation{}, err
	}
	op := deploy.CheckedOperation{Write: sess.ExecuteScript, Verify: func(ctx context.Context) error { return read(ctx, true) }}
	if current.Vendor == "paloalto" {
		op.Write = sess.CommitScript
	}
	return op, nil
}

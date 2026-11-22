package netops

import (
	"context"
	"fmt"

	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/deploy"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/httpx"
)

type capability struct {
	Action    string `json:"action"`
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
}

type deviceCapabilities struct {
	DeviceID      int64        `json:"deviceId"`
	Profile       string       `json:"profile"`
	ProfileSource string       `json:"profileSource"`
	Actions       []capability `json:"actions"`
}

func (n *Module) capabilities(guard *authz.Guard) gin.HandlerFunc {
	return func(c *gin.Context) {
		id, err := httpx.ParamID(c, "id")
		if err != nil {
			httpx.Fail(c, err)
			return
		}
		caps, err := n.deviceCapabilities(c.Request.Context(), guard, auth.Actor(c), id)
		httpx.Respond(c, caps, err)
	}
}

func (n *Module) deviceCapabilities(ctx context.Context, guard *authz.Guard, actor, id int64) (deviceCapabilities, error) {
	conn, err := n.connections.Effective(ctx, id)
	if err != nil {
		return deviceCapabilities{}, err
	}
	var lease access.Lease
	if err := n.db.WithContext(ctx).Model(&access.Lease{}).Where("device_id = ?", id).Select("state").Limit(1).Find(&lease).Error; err != nil {
		return deviceCapabilities{}, fmt.Errorf("netops: device lease: %w", err)
	}
	reason := conn.Reason
	if !conn.WriteReady && reason == "" {
		reason = access.ReasonDeviceUnavailable
	}
	if !n.deployEnabled {
		reason = "deploy_disabled"
	} else if lease.State == access.LeaseQuarantined {
		reason = "device_quarantined"
	} else if lease.State == access.LeaseHeld {
		reason = "device_busy"
	}
	actions := []capability{}
	for _, item := range []struct{ action, permission, reason string }{
		{"editInventory", device.PermEdit, ""},
		{"configureConnection", device.PermConnection, ""},
		{"prepareDeployment", deploy.PermCreate, reason},
	} {
		allowed, err := guard.Allowed(ctx, actor, item.permission)
		if err != nil {
			return deviceCapabilities{}, err
		}
		if allowed {
			actions = append(actions, capability{Action: item.action, Available: item.reason == "", Reason: item.reason})
		}
	}
	return deviceCapabilities{DeviceID: id, Profile: conn.Profile, ProfileSource: conn.ProfileSource, Actions: actions}, nil
}

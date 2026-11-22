package deploy

import (
	"context"
	"fmt"
	"slices"

	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/httpx"
)

// Template describes a server-owned operation for particular device profiles.
type Template struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Risk     string   `json:"risk"`
	Profiles []string `json:"profiles"`
}

var templates = []Template{
	{ID: "inspect-version", Name: "查看设备版本", Risk: "standard", Profiles: []string{"cisco_ios", "cisco_nxos"}},
	{ID: "ensure-vlan", Name: "创建 VLAN", Risk: "normal", Profiles: []string{"cisco_ios", "cisco_nxos"}},
}

var errTemplate = apperr.New(apperr.KindInvalid, "deploy.invalid_template", "设备画像或参数不符合模板要求")

type templateInput struct {
	RequestKey string         `json:"requestKey" binding:"required,uuid"`
	Title      string         `json:"title" binding:"required,max=200"`
	TemplateID string         `json:"templateId" binding:"required"`
	DeviceIDs  []int64        `json:"deviceIds" binding:"required,min=1,dive,gt=0"`
	Parameters map[string]int `json:"parameters"`
}

func (t *Template) render(params map[string]int) (string, error) {
	switch t.ID {
	case "inspect-version":
		if len(params) == 0 {
			return "show version", nil
		}
	case "ensure-vlan":
		if id := params["vlanId"]; len(params) == 1 && id >= 2 && id <= 1001 {
			return fmt.Sprintf("configure terminal\nvlan %d\nend", id), nil
		}
	}
	return "", errTemplate
}

func (s *Service) fromTemplate(ctx context.Context, actor int64, in templateInput) (Deployment, error) {
	for _, t := range templates {
		if t.ID != in.TemplateID {
			continue
		}
		script, err := t.render(in.Parameters)
		if err != nil {
			return Deployment{}, err
		}
		if len(in.DeviceIDs) > s.cfg.MaxTargets {
			return Deployment{}, ErrTooLarge
		}
		targets := make([]TargetInput, 0, len(in.DeviceIDs))
		for _, id := range in.DeviceIDs {
			targets = append(targets, TargetInput{DeviceID: id, Script: script})
		}
		return s.Create(ctx, actor, Input{template: &t, RequestKey: in.RequestKey, Title: in.Title, Targets: targets})
	}
	return Deployment{}, errTemplate
}

func (h *Handler) fromTemplate(c *gin.Context) {
	var in templateInput
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	d, err := h.svc.fromTemplate(c.Request.Context(), auth.Actor(c), in)
	httpx.Respond(c, d, err)
}

func (t *Template) accepts(profile string) bool {
	return t == nil || slices.Contains(t.Profiles, profile)
}

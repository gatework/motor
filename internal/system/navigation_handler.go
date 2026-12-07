package system

import (
	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/httpx"
)

// RegisterNavigation mounts the shared presentation and the restricted editor.
func RegisterNavigation(r gin.IRoutes, z *authz.Guard, service *Navigation) {
	h := navigationHandler{service: service, guard: z}
	read, write := z.Require(PermMenuList), z.Require(PermMenuEdit)
	r.GET("/navigation", h.runtime)
	r.GET("/navigation/config", read, h.config)
	r.GET("/navigation/defaults", read, h.defaults)
	r.PUT("/navigation/config", read, write, h.publish)
	r.POST("/navigation/reset", read, write, h.reset)
}

type navigationHandler struct {
	service *Navigation
	guard   *authz.Guard
}

func (h navigationHandler) runtime(c *gin.Context) {
	ctx := c.Request.Context()
	doc, err := h.service.Config(ctx)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	grants, err := h.guard.Permissions(ctx, auth.Actor(c))
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, gin.H{"version": doc.Version, "items": publishedNavigation(doc.Items, grants), "activeManifestVersion": NavigationManifestVersion})
}

func (h navigationHandler) config(c *gin.Context) {
	doc, err := h.service.Config(c.Request.Context())
	respondNavigation(c, doc, err)
}

func (h navigationHandler) defaults(c *gin.Context) {
	httpx.OK(c, gin.H{"activeManifestVersion": NavigationManifestVersion, "items": defaultNavigation()})
}

func (h navigationHandler) publish(c *gin.Context) {
	var req struct {
		NavigationRevision
		Items []NavigationNode `json:"items" binding:"required,max=200"`
	}
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	doc, err := h.service.Publish(c.Request.Context(), auth.Actor(c), req.NavigationRevision, req.Items)
	respondNavigation(c, doc, err)
}

func (h navigationHandler) reset(c *gin.Context) {
	var req NavigationRevision
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	doc, err := h.service.Publish(c.Request.Context(), auth.Actor(c), req, defaultNavigation())
	respondNavigation(c, doc, err)
}

func respondNavigation(c *gin.Context, doc NavigationConfig, err error) {
	httpx.Respond(c, gin.H{"activeManifestVersion": NavigationManifestVersion, "config": doc}, err)
}

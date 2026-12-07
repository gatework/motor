package iam

import (
	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/platform/httpx"
)

// RegisterHTTP mounts public recovery endpoints.
func (s *Recovery) RegisterHTTP(public gin.IRoutes) {
	public.GET("/password-recovery/options", func(c *gin.Context) { httpx.OK(c, gin.H{"enabled": s.origin != ""}) })
	public.POST("/password-recovery/requests", func(c *gin.Context) {
		var in struct {
			Email string `json:"email" binding:"required,email,max=128"`
		}
		if err := httpx.BindJSON(c, &in); err != nil {
			httpx.Fail(c, err)
			return
		}
		err := s.Request(c.Request.Context(), in.Email, c.ClientIP())
		httpx.Respond(c, gin.H{"cooldownSeconds": 60}, err)
	})
	public.POST("/password-recovery/validate", func(c *gin.Context) {
		var in struct {
			Token string `json:"token" binding:"required,max=128"`
		}
		if err := httpx.BindJSON(c, &in); err != nil {
			httpx.Fail(c, err)
			return
		}
		httpx.Respond(c, nil, s.Validate(c.Request.Context(), in.Token, c.ClientIP()))
	})
	public.POST("/password-recovery/reset", func(c *gin.Context) {
		var in struct {
			Token    string `json:"token" binding:"required,max=128"`
			Password string `json:"password" binding:"required,max=128"`
		}
		if err := httpx.BindJSON(c, &in); err != nil {
			httpx.Fail(c, err)
			return
		}
		httpx.Respond(c, nil, s.Reset(c.Request.Context(), in.Token, in.Password, c.ClientIP()))
	})
}

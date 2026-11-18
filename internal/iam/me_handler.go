package iam

import (
	"path/filepath"

	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/httpx"
)

// MeHandler serves the signed-in user's own profile, password, avatar and
// MFA enrolment.
type MeHandler struct {
	profiles *Profiles
	mfa      *MFA
}

// NewMeHandler returns the self-service handler.
func NewMeHandler(profiles *Profiles, mfa *MFA) *MeHandler {
	return &MeHandler{profiles: profiles, mfa: mfa}
}

// Register mounts the self-service routes; they need only authentication.
func (h *MeHandler) Register(authed gin.IRoutes) {
	authed.GET("/me/profile", h.profile)
	authed.PUT("/me/profile", h.updateProfile)
	authed.PUT("/me/password", h.changePassword)
	authed.PUT("/me/avatar", h.setAvatar)
	authed.GET("/me/mfa", h.mfaStatus)
	authed.POST("/me/mfa/setup", h.mfaSetup)
	authed.POST("/me/mfa/cancel", h.mfaCancel)
	authed.POST("/me/mfa/enable", h.mfaEnable)
	authed.POST("/me/mfa/disable", h.mfaDisable)
	authed.POST("/me/mfa/recovery-codes", h.mfaRecoveryCodes)
}

type changePasswordRequest struct {
	OldPassword string `json:"oldPassword" binding:"required"`
	NewPassword string `json:"newPassword" binding:"required"`
}

type mfaPasswordRequest struct {
	Password string `json:"password" binding:"required"`
}

type mfaCodeRequest struct {
	Code string `json:"code" binding:"required,len=6,numeric"`
}

type mfaDisableRequest struct {
	Password string `json:"password" binding:"required"`
	Code     string `json:"code" binding:"required,len=6,numeric"`
}

type recoveryCodes struct {
	RecoveryCodes []string `json:"recoveryCodes"`
}

func (h *MeHandler) profile(c *gin.Context) {
	p, err := h.profiles.Get(c.Request.Context(), auth.Actor(c))
	httpx.Respond(c, p, err)
}

func (h *MeHandler) updateProfile(c *gin.Context) {
	var in ProfileInput
	if err := httpx.BindJSON(c, &in); err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Respond(c, nil, h.profiles.Update(c.Request.Context(), auth.Actor(c), in))
}

func (h *MeHandler) changePassword(c *gin.Context) {
	var req changePasswordRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	tok, err := h.profiles.ChangePassword(c.Request.Context(), auth.Actor(c), req.OldPassword, req.NewPassword)
	httpx.Respond(c, tok, err)
}

func (h *MeHandler) setAvatar(c *gin.Context) {
	fh, err := c.FormFile("file")
	if err != nil {
		httpx.Fail(c, apperr.ErrInvalid.WithMessage("请选择要上传的图片"))
		return
	}
	f, err := fh.Open()
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	defer func() { _ = f.Close() }() // read-only multipart part
	url, err := h.profiles.SetAvatar(c.Request.Context(), auth.Actor(c), filepath.Ext(fh.Filename), f)
	httpx.Respond(c, gin.H{"url": url}, err)
}

func (h *MeHandler) mfaStatus(c *gin.Context) {
	st, err := h.mfa.Status(c.Request.Context(), auth.Actor(c))
	httpx.Respond(c, st, err)
}

func (h *MeHandler) mfaSetup(c *gin.Context) {
	var req mfaPasswordRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	setup, err := h.mfa.Setup(c.Request.Context(), auth.Actor(c), req.Password)
	httpx.Respond(c, setup, err)
}

func (h *MeHandler) mfaCancel(c *gin.Context) {
	httpx.Respond(c, nil, h.mfa.Cancel(c.Request.Context(), auth.Actor(c)))
}

func (h *MeHandler) mfaEnable(c *gin.Context) {
	var req mfaCodeRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	codes, err := h.mfa.Enable(c.Request.Context(), auth.Actor(c), req.Code)
	httpx.Respond(c, recoveryCodes{RecoveryCodes: codes}, err)
}

func (h *MeHandler) mfaDisable(c *gin.Context) {
	var req mfaDisableRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Respond(c, nil, h.mfa.Disable(c.Request.Context(), auth.Actor(c), req.Password, req.Code))
}

func (h *MeHandler) mfaRecoveryCodes(c *gin.Context) {
	var req mfaCodeRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	codes, err := h.mfa.RegenerateRecoveryCodes(c.Request.Context(), auth.Actor(c), req.Code)
	httpx.Respond(c, recoveryCodes{RecoveryCodes: codes}, err)
}

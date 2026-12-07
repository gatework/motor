package iam

import (
	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/httpx"
)

// SessionHandler serves sign-in, sign-out and the current user.
type SessionHandler struct {
	sessions *Sessions
	captchas *Captchas
}

// NewSessionHandler returns the session handler.
func NewSessionHandler(sessions *Sessions, captchas *Captchas) *SessionHandler {
	return &SessionHandler{sessions: sessions, captchas: captchas}
}

// Register mounts the public routes on public and the signed-in routes on
// authed.
func (h *SessionHandler) Register(public, authed gin.IRoutes) {
	public.GET("/captcha", h.captcha)
	public.POST("/session", h.login)
	public.POST("/session/mfa", h.completeMFA)
	authed.DELETE("/session", h.logout)
	authed.POST("/session/refresh", h.refresh)
	authed.GET("/me", h.me)
}

type loginRequest struct {
	Username  string `json:"username" binding:"required,max=64"`
	Password  string `json:"password" binding:"required,max=128"`
	CaptchaID string `json:"captchaId" binding:"max=64"`
	Captcha   string `json:"captcha" binding:"max=16"`
}

func (h *SessionHandler) captcha(c *gin.Context) {
	cp, err := h.captchas.New(c.Request.Context())
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, cp)
}

func (h *SessionHandler) login(c *gin.Context) {
	var req loginRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	tok, err := h.sessions.Login(c.Request.Context(), LoginInput{
		Username:  req.Username,
		Password:  req.Password,
		CaptchaID: req.CaptchaID,
		Captcha:   req.Captcha,
		ClientIP:  c.ClientIP(),
		UserAgent: c.Request.UserAgent(),
	})
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, tok)
}

type mfaLoginRequest struct {
	ChallengeToken string `json:"challengeToken" binding:"required,max=64"`
	Code           string `json:"code" binding:"omitempty,len=6,numeric"`
	RecoveryCode   string `json:"recoveryCode" binding:"max=16"`
}

func (h *SessionHandler) completeMFA(c *gin.Context) {
	var req mfaLoginRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	if (req.Code == "") == (req.RecoveryCode == "") {
		httpx.Fail(c, apperr.ErrInvalid.WithMessage("请提供验证码或恢复码之一"))
		return
	}
	tok, err := h.sessions.CompleteMFA(c.Request.Context(), MFAInput{
		Challenge:    req.ChallengeToken,
		Code:         req.Code,
		RecoveryCode: req.RecoveryCode,
		UserAgent:    c.Request.UserAgent(),
		ClientIP:     c.ClientIP(),
	})
	httpx.Respond(c, tok, err)
}

func (h *SessionHandler) logout(c *gin.Context) {
	p, ok := auth.Current(c)
	if !ok {
		httpx.Fail(c, apperr.ErrUnauthenticated)
		return
	}
	if err := h.sessions.Logout(c.Request.Context(), p.UserID); err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, nil)
}

func (h *SessionHandler) refresh(c *gin.Context) {
	p, ok := auth.Current(c)
	if !ok {
		httpx.Fail(c, apperr.ErrUnauthenticated)
		return
	}
	tok, err := h.sessions.Refresh(p)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, tok)
}

func (h *SessionHandler) me(c *gin.Context) {
	p, ok := auth.Current(c)
	if !ok {
		httpx.Fail(c, apperr.ErrUnauthenticated)
		return
	}
	me, err := h.sessions.Me(c.Request.Context(), p.UserID)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, me)
}

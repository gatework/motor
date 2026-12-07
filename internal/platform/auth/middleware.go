package auth

import (
	"context"
	"errors"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/httpx"
)

const keyPrincipal = "auth.principal"

// Principal is the authenticated caller of a request.
type Principal struct {
	Version int64
	UserID  int64
}

// VersionSource returns a user's current auth version and whether the user
// may sign in at all. The iam package implements it with a cache in front
// of the database.
type VersionSource interface {
	AuthVersion(ctx context.Context, userID int64) (version int64, active bool, err error)
}

// Middleware authenticates the request from its bearer token. It rejects
// tokens whose version no longer matches the user's, and disabled users.
func Middleware(iss *Issuer, versions VersionSource) gin.HandlerFunc {
	return func(c *gin.Context) {
		raw, ok := bearer(c)
		if !ok {
			httpx.Fail(c, apperr.ErrUnauthenticated)
			return
		}
		claims, err := iss.Verify(raw)
		if err != nil {
			httpx.Fail(c, apperr.ErrUnauthenticated.WithMessage("登录已过期，请重新登录"))
			return
		}
		version, active, err := versions.AuthVersion(c.Request.Context(), claims.UserID)
		switch {
		case errors.Is(err, apperr.ErrNotFound):
			httpx.Fail(c, apperr.ErrUnauthenticated)
			return
		case err != nil:
			httpx.Fail(c, err)
			return
		case !active || version != claims.Version:
			httpx.Fail(c, apperr.ErrUnauthenticated.WithMessage("登录已失效，请重新登录"))
			return
		}
		c.Set(keyPrincipal, Principal{UserID: claims.UserID, Version: claims.Version})
		c.Next()
	}
}

// Current returns the authenticated caller. It is false outside Middleware.
func Current(c *gin.Context) (Principal, bool) {
	v, ok := c.Get(keyPrincipal)
	if !ok {
		return Principal{}, false
	}
	p, ok := v.(Principal)
	return p, ok
}

// Actor returns the authenticated user's ID, or 0 outside Middleware.
// Handlers pass it to services that record who changed what.
func Actor(c *gin.Context) int64 {
	p, _ := Current(c)
	return p.UserID
}

// bearer returns the raw bearer token of the request.
func bearer(c *gin.Context) (string, bool) {
	h := c.GetHeader("Authorization")
	scheme, token, ok := strings.Cut(h, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return "", false
	}
	return strings.TrimSpace(token), true
}

package httpx

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"time"

	"github.com/gin-gonic/gin"
)

// HeaderRequestID carries the request ID in both directions.
const HeaderRequestID = "X-Request-Id"

const (
	keyRequestID = "httpx.request_id"
	keyLogger    = "httpx.logger"
)

// Observe assigns a request ID, attaches a request-scoped logger and writes
// one access log line per request.
func Observe(log *slog.Logger) gin.HandlerFunc {
	return func(c *gin.Context) {
		id := c.GetHeader(HeaderRequestID)
		if id == "" || len(id) > 64 {
			id = newRequestID()
		}
		c.Set(keyRequestID, id)
		c.Header(HeaderRequestID, id)
		reqLog := log.With(slog.String("request_id", id))
		c.Set(keyLogger, reqLog)

		start := time.Now()
		c.Next()
		reqLog.InfoContext(c.Request.Context(), "http request",
			slog.String("method", c.Request.Method),
			slog.String("route", c.FullPath()),
			slog.Int("status", c.Writer.Status()),
			slog.Duration("duration", time.Since(start)),
			slog.String("client_ip", c.ClientIP()),
		)
	}
}

// Recover turns a panic into an internal error response.
func Recover() gin.HandlerFunc {
	return gin.CustomRecoveryWithWriter(nil, func(c *gin.Context, rec any) {
		Logger(c).ErrorContext(c.Request.Context(), "panic recovered", slog.Any("panic", rec))
		Fail(c, errPanic)
	})
}

// RequestID returns the current request's ID.
func RequestID(c *gin.Context) string {
	return c.GetString(keyRequestID)
}

// Logger returns the request-scoped logger, or the default logger outside
// Observe.
func Logger(c *gin.Context) *slog.Logger {
	if l, ok := c.Get(keyLogger); ok {
		if log, ok := l.(*slog.Logger); ok {
			return log
		}
	}
	return slog.Default()
}

func newRequestID() string {
	var b [12]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never returns an error
	return hex.EncodeToString(b[:])
}

var errPanic = errors.New("httpx: handler panicked")

// Package httpx holds the HTTP contract shared by every handler: the
// response envelope, pagination, request binding, error mapping and the
// request-scoped logger.
package httpx

import (
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/gatework/motor/internal/platform/apperr"
)

// Envelope is the body of every JSON response.
type Envelope struct {
	RequestID string `json:"requestId"`
	Code      int    `json:"code"`
	Msg       string `json:"msg"`
	Reason    string `json:"reason,omitempty"`
	Data      any    `json:"data,omitempty"`
}

// OK writes data with status 200.
func OK(c *gin.Context, data any) {
	c.JSON(http.StatusOK, Envelope{
		RequestID: RequestID(c),
		Code:      http.StatusOK,
		Msg:       "ok",
		Data:      data,
	})
}

// PageData is the data of a paginated response.
type PageData[T any] struct {
	List      []T   `json:"list"`
	Count     int64 `json:"count"`
	PageIndex int   `json:"pageIndex"`
	PageSize  int   `json:"pageSize"`
}

// Page writes one page of a list. A nil list is sent as [].
func Page[T any](c *gin.Context, list []T, count int64, p PageQuery) {
	if list == nil {
		list = []T{}
	}
	OK(c, PageData[T]{List: list, Count: count, PageIndex: p.PageIndex, PageSize: p.PageSize})
}

// Fail writes err as an error response. Classified errors show their
// message; anything else is logged and reported as an internal error so that
// its text never reaches the client.
func Fail(c *gin.Context, err error) {
	e, ok := apperr.As(err)
	if !ok || e.Kind == apperr.KindInternal {
		Logger(c).ErrorContext(c.Request.Context(), "request failed", slog.Any("error", err))
		e = apperr.New(apperr.KindInternal, "internal_error", "服务器内部错误")
	} else if e.Kind == apperr.KindUnavailable {
		Logger(c).WarnContext(c.Request.Context(), "request unavailable", slog.Any("error", err))
	}
	status := e.Kind.HTTPStatus()
	c.AbortWithStatusJSON(status, Envelope{
		RequestID: RequestID(c),
		Code:      status,
		Msg:       e.Message,
		Reason:    e.Reason,
	})
}

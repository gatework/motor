// Package apperr classifies errors that cross the HTTP or task boundary.
//
// A domain declares its failures once, as sentinels made with New, and wraps
// causes with fmt.Errorf("...: %w", err). The HTTP layer maps the Kind to a
// status and shows Message; Reason is a stable machine-readable code.
package apperr

import (
	"errors"
	"net/http"
)

// Kind is the broad class of a failure.
type Kind int

// Kinds, ordered from the zero value, which means an unclassified failure.
const (
	KindInternal Kind = iota
	KindInvalid
	KindUnauthenticated
	KindForbidden
	KindNotFound
	KindConflict
	KindTooManyRequests
	KindUnavailable
)

// String returns the kind's lowercase name.
func (k Kind) String() string {
	switch k {
	case KindInternal:
		return "internal"
	case KindInvalid:
		return "invalid"
	case KindUnauthenticated:
		return "unauthenticated"
	case KindForbidden:
		return "forbidden"
	case KindNotFound:
		return "not_found"
	case KindConflict:
		return "conflict"
	case KindTooManyRequests:
		return "too_many_requests"
	case KindUnavailable:
		return "unavailable"
	}
	return "unknown"
}

// HTTPStatus returns the status code that represents the kind.
func (k Kind) HTTPStatus() int {
	switch k {
	case KindInternal:
		return http.StatusInternalServerError
	case KindInvalid:
		return http.StatusBadRequest
	case KindUnauthenticated:
		return http.StatusUnauthorized
	case KindForbidden:
		return http.StatusForbidden
	case KindNotFound:
		return http.StatusNotFound
	case KindConflict:
		return http.StatusConflict
	case KindTooManyRequests:
		return http.StatusTooManyRequests
	case KindUnavailable:
		return http.StatusServiceUnavailable
	}
	return http.StatusInternalServerError
}

// Error is a classified failure. Two errors are equal under errors.Is when
// their reasons match, so a sentinel still matches after WithMessage.
type Error struct {
	Kind    Kind
	Reason  string
	Message string
}

// New returns a classified error. reason is a stable dotted code such as
// "circuit.not_found"; message is safe to show to an operator.
func New(kind Kind, reason, message string) *Error {
	return &Error{Kind: kind, Reason: reason, Message: message}
}

// Error implements error.
func (e *Error) Error() string {
	return e.Reason + ": " + e.Message
}

// Is reports whether target is an *Error with the same reason.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Reason == e.Reason
}

// WithMessage returns a copy of e with a more specific operator message.
func (e *Error) WithMessage(message string) *Error {
	c := *e
	c.Message = message
	return &c
}

// As returns the classified error in err's chain.
func As(err error) (*Error, bool) {
	if e, ok := errors.AsType[*Error](err); ok {
		return e, true
	}
	return nil, false
}

// Generic classified errors shared by all domains.
var (
	ErrInvalid         = New(KindInvalid, "invalid_request", "请求参数不正确")
	ErrUnauthenticated = New(KindUnauthenticated, "unauthenticated", "请先登录")
	ErrForbidden       = New(KindForbidden, "forbidden", "没有权限执行此操作")
	ErrNotFound        = New(KindNotFound, "not_found", "资源不存在")
	ErrConflict        = New(KindConflict, "conflict", "数据已被修改，请刷新后重试")
	ErrTooManyRequests = New(KindTooManyRequests, "too_many_requests", "请求过于频繁，请稍后再试")
	ErrUnavailable     = New(KindUnavailable, "unavailable", "服务暂不可用")
)

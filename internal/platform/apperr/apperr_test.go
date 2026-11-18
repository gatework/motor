package apperr_test

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/gatework/motor/internal/platform/apperr"
)

func TestError_IsMatchesByReason(t *testing.T) {
	t.Parallel()
	errGone := apperr.New(apperr.KindNotFound, "thing.not_found", "gone")
	wrapped := fmt.Errorf("load thing 3: %w", errGone.WithMessage("thing 3 is gone"))

	if !errors.Is(wrapped, errGone) {
		t.Fatal("errors.Is lost the sentinel after WithMessage and wrapping")
	}
	if errors.Is(wrapped, apperr.ErrNotFound) {
		t.Fatal("errors.Is matched a different reason of the same kind")
	}
	e, ok := apperr.As(wrapped)
	if !ok || e.Message != "thing 3 is gone" || e.Kind.HTTPStatus() != http.StatusNotFound {
		t.Fatalf("As() = %+v, %t", e, ok)
	}
}

func TestAs_Unclassified(t *testing.T) {
	t.Parallel()
	if _, ok := apperr.As(errors.New("boom")); ok {
		t.Fatal("As() classified a plain error")
	}
}

func TestKind_HTTPStatus(t *testing.T) {
	t.Parallel()
	tests := map[apperr.Kind]int{
		apperr.KindInternal:        http.StatusInternalServerError,
		apperr.KindInvalid:         http.StatusBadRequest,
		apperr.KindUnauthenticated: http.StatusUnauthorized,
		apperr.KindForbidden:       http.StatusForbidden,
		apperr.KindNotFound:        http.StatusNotFound,
		apperr.KindConflict:        http.StatusConflict,
		apperr.KindTooManyRequests: http.StatusTooManyRequests,
		apperr.KindUnavailable:     http.StatusServiceUnavailable,
	}
	for k, want := range tests {
		if got := k.HTTPStatus(); got != want {
			t.Errorf("%s.HTTPStatus() = %d, want %d", k, got, want)
		}
	}
}

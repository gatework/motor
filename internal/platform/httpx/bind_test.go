package httpx_test

import (
	"testing"

	"github.com/gatework/motor/internal/platform/httpx"
)

func TestPageQuery_Normalize(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		in         httpx.PageQuery
		want       httpx.PageQuery
		wantOffset int
	}{
		{"zero value uses defaults", httpx.PageQuery{}, httpx.PageQuery{PageIndex: 1, PageSize: httpx.DefaultPageSize}, 0},
		{"oversized page is capped", httpx.PageQuery{PageIndex: 3, PageSize: 10_000}, httpx.PageQuery{PageIndex: 3, PageSize: httpx.MaxPageSize}, 400},
		{"negative index starts at one", httpx.PageQuery{PageIndex: -2, PageSize: 10}, httpx.PageQuery{PageIndex: 1, PageSize: 10}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := tt.in.Normalize()
			if got != tt.want || got.Offset() != tt.wantOffset {
				t.Fatalf("Normalize() = %+v offset %d, want %+v offset %d", got, got.Offset(), tt.want, tt.wantOffset)
			}
		})
	}
}

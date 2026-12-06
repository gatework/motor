package page_test

import (
	"math"
	"slices"
	"testing"

	"github.com/gatework/motor/internal/platform/page"
)

func TestQuery_Normalize(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		in         page.Query
		want       page.Query
		wantOffset int
	}{
		{"zero value uses defaults", page.Query{}, page.Query{PageIndex: 1, PageSize: page.DefaultSize}, 0},
		{"oversized page is capped", page.Query{PageIndex: 3, PageSize: 10_000}, page.Query{PageIndex: 3, PageSize: page.MaxSize}, 400},
		{"negative index starts at one", page.Query{PageIndex: -2, PageSize: 10}, page.Query{PageIndex: 1, PageSize: 10}, 0},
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

func TestNew_NilListEncodesEmpty(t *testing.T) {
	t.Parallel()
	r := page.New[int](nil, 0, page.Query{PageIndex: 1, PageSize: 20})
	if r.List == nil {
		t.Fatal("New() kept a nil list")
	}
}

func TestSlice(t *testing.T) {
	t.Parallel()
	list := []int{1, 2, 3}
	last := page.Slice(list, page.Query{PageIndex: 2, PageSize: 2})
	if last.Count != 3 || last.PageIndex != 2 || last.PageSize != 2 || !slices.Equal(last.List, []int{3}) {
		t.Fatalf("last page = %+v", last)
	}
	outside := page.Slice(list, page.Query{PageIndex: math.MaxInt, PageSize: 2})
	if outside.Count != 3 || outside.List == nil || len(outside.List) != 0 {
		t.Fatalf("out-of-range page = %+v", outside)
	}
}

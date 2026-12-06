// Package page defines list pagination shared by services and handlers.
package page

// Size bounds.
const (
	DefaultSize = 20
	MaxSize     = 200
)

// Query selects one page. PageIndex is 1-based.
type Query struct {
	PageIndex int `form:"pageIndex" json:"pageIndex"`
	PageSize  int `form:"pageSize" json:"pageSize"`
}

// Normalize clamps the query to valid bounds.
func (q Query) Normalize() Query {
	if q.PageIndex < 1 {
		q.PageIndex = 1
	}
	if q.PageSize < 1 {
		q.PageSize = DefaultSize
	}
	q.PageSize = min(q.PageSize, MaxSize)
	return q
}

// Offset returns the number of rows before the page.
func (q Query) Offset() int {
	return (q.PageIndex - 1) * q.PageSize
}

// Result is one page of a list.
type Result[T any] struct {
	List      []T   `json:"list"`
	Count     int64 `json:"count"`
	PageIndex int   `json:"pageIndex"`
	PageSize  int   `json:"pageSize"`
}

// New builds a result; a nil list becomes empty so it encodes as [].
func New[T any](list []T, count int64, q Query) Result[T] {
	if list == nil {
		list = []T{}
	}
	return Result[T]{List: list, Count: count, PageIndex: q.PageIndex, PageSize: q.PageSize}
}

// Slice returns one page of an already ordered list.
func Slice[T any](list []T, q Query) Result[T] {
	q = q.Normalize()
	if q.PageIndex-1 > len(list)/q.PageSize {
		return New[T](nil, int64(len(list)), q)
	}
	start := q.Offset()
	end := start + min(q.PageSize, len(list)-start)
	return New(list[start:end], int64(len(list)), q)
}

// Map converts every item of r.
func Map[T, U any](r Result[T], fn func(T) U) Result[U] {
	out := make([]U, len(r.List))
	for i, v := range r.List {
		out[i] = fn(v)
	}
	return Result[U]{List: out, Count: r.Count, PageIndex: r.PageIndex, PageSize: r.PageSize}
}

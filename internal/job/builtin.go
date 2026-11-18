package job

import (
	"context"
	"slices"
	"strings"
)

// Builtin is a function a builtin job can run. Run returns text for the
// run's output.
type Builtin struct {
	Name        string
	Description string
	Run         func(ctx context.Context, args string) (string, error)
}

// BuiltinInfo describes a builtin for pickers.
type BuiltinInfo struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// Builtins is the set of functions builtin jobs may name. It is built once
// in the composition root and never changed.
type Builtins struct {
	byName map[string]Builtin
}

// NewBuiltins returns a set of builtins. Later duplicates replace earlier
// ones with the same name.
func NewBuiltins(list ...Builtin) Builtins {
	m := make(map[string]Builtin, len(list))
	for _, b := range list {
		m[b.Name] = b
	}
	return Builtins{byName: m}
}

// Info lists the builtins by name.
func (b Builtins) Info() []BuiltinInfo {
	out := make([]BuiltinInfo, 0, len(b.byName))
	for _, v := range b.byName {
		out = append(out, BuiltinInfo{Name: v.Name, Description: v.Description})
	}
	slices.SortFunc(out, func(x, y BuiltinInfo) int { return strings.Compare(x.Name, y.Name) })
	return out
}

func (b Builtins) lookup(name string) (Builtin, bool) {
	v, ok := b.byName[name]
	return v, ok
}

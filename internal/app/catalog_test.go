package app_test

import (
	"encoding/json"
	"flag"
	"os"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/gatework/motor/internal/app"
)

var update = flag.Bool("update", false, "rewrite golden files")

type permission struct {
	Key    string `json:"key"`
	Parent string `json:"parent,omitempty"`
	Name   string `json:"name"`
}

// TestCatalog_Golden keeps docs/permissions.json, the list of permission
// keys the frontend checks itself against, in step with the code. Run with
// -update after changing a Permissions function.
func TestCatalog_Golden(t *testing.T) {
	t.Parallel()
	var got []permission
	for _, p := range app.Catalog() {
		got = append(got, permission{Key: p.Key, Parent: p.Parent, Name: p.Name})
	}
	const path = "../../docs/permissions.json"
	if *update {
		b, err := json.MarshalIndent(got, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var want []permission
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("docs/permissions.json is stale; run go test ./internal/app -run Catalog -update (-file +code):\n%s", diff)
	}
}

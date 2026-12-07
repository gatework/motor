package system

import (
	"errors"
	"sync"
	"testing"

	"github.com/gatework/motor/internal/platform/database/dbtest"
)

func TestNavigationValidation(t *testing.T) {
	t.Parallel()
	parent, other := "g", "h"
	group := NavigationNode{Key: parent, Kind: "group", Title: "Network"}
	page := NavigationNode{Key: "p", Kind: "page", RouteID: "iam.users", Title: "Inventory", ParentKey: &parent}
	cases := map[string][]NavigationNode{
		"duplicate key":  {group, group},
		"duplicate page": {page, {Key: "p2", Kind: "page", Title: "Copy", RouteID: "iam.users"}, group},
		"unknown route":  {{Key: "p", Kind: "page", Title: "Test", RouteID: "/system/users"}},
		"cycle":          {{Key: parent, Kind: "group", Title: "A", ParentKey: &other}, {Key: other, Kind: "group", Title: "B", ParentKey: &parent}},
		"missing parent": {page},
		"invalid icon":   {{Key: "p", Kind: "group", Title: "A", Icon: "https://example.org/icon"}},
		"empty key":      {{Kind: "group", Title: "A"}},
		"too deep":       {{Key: "top", Kind: "group", Title: "Top"}, {Key: other, Kind: "group", Title: "Middle", ParentKey: new("top")}, {Key: parent, Kind: "group", Title: "Child", ParentKey: &other}, page},
	}
	for name, items := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := validateNavigation(items); !errors.Is(err, errNavigationInvalid) {
				t.Fatalf("validate = %v", err)
			}
		})
	}
	if err := validateNavigation(defaultNavigation()); err != nil {
		t.Fatal(err)
	}
	if err := validateNavigation([]NavigationNode{}); err != nil {
		t.Fatal(err)
	}
	if err := validateNavigation([]NavigationNode{page, group}); err != nil {
		t.Fatal(err)
	}
}

func TestNavigationPublish(t *testing.T) {
	t.Parallel()
	db := dbtest.New(t)
	if err := db.Exec("INSERT INTO users (id, username, password_hash) VALUES (1,'operator','unused')").Error; err != nil {
		t.Fatal(err)
	}
	s := NewNavigation(db)
	doc, err := s.Config(t.Context())
	if err != nil || doc.Version != 1 || len(doc.Items) == 0 {
		t.Fatalf("initial = %+v, %v", doc, err)
	}
	rev := NavigationRevision{Version: 1, ClientManifestVersion: NavigationManifestVersion}
	wrong := rev
	wrong.ClientManifestVersion = "old"
	if _, err := s.Publish(t.Context(), 1, wrong, doc.Items); !errors.Is(err, errNavigationManifest) {
		t.Fatalf("manifest = %v", err)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for n := range 2 {
		wg.Go(func() {
			items := []NavigationNode{{Key: "g", Kind: "group", Title: "Changes", Sort: n}}
			out, err := s.Publish(t.Context(), 1, rev, items)
			if err == nil && (out.Version != 2 || len(out.Items) != 1 || out.Items[0].Sort != n || out.UpdatedBy == nil || *out.UpdatedBy != 1) {
				t.Errorf("published revision = %+v", out)
			}
			results <- err
		})
	}
	wg.Wait()
	close(results)
	var success, conflicts int
	for err := range results {
		switch {
		case err == nil:
			success++
		case errors.Is(err, errNavigationConflict):
			conflicts++
		default:
			t.Fatal(err)
		}
	}
	if success != 1 || conflicts != 1 {
		t.Fatalf("successful/conflicting writes = %d/%d", success, conflicts)
	}
	doc, err = NewNavigation(db).Config(t.Context())
	if err != nil || doc.Version != 2 || len(doc.Items) != 1 {
		t.Fatalf("read-back = %+v, %v", doc, err)
	}
	rev.Version = 2
	if _, err := s.Publish(t.Context(), 1, rev, []NavigationNode{}); err != nil {
		t.Fatal(err)
	}
	doc, err = s.Config(t.Context())
	if err != nil || doc.Items == nil || len(doc.Items) != 0 {
		t.Fatalf("deliberately empty menu = %+v, %v", doc, err)
	}
}

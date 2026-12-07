package app_test

import (
	"fmt"
	"net/http"
	"slices"
	"testing"

	"github.com/gatework/motor/internal/system"
)

func TestHTTP_NavigationPublishingAndPermissions(t *testing.T) {
	h, _ := newApp(t)
	admin := &client{t: t, h: h}
	const runtime = "/api/v1/navigation"
	const editor = runtime + "/config"
	const reset = runtime + "/reset"
	expectEndpoint(admin, 401, http.MethodGet, runtime, nil)
	admin.login("admin", "123456")
	type editorResponse struct{ Config system.NavigationConfig }
	doc := responseData[editorResponse](t, expectEndpoint(admin, 200, http.MethodGet, editor, nil)).Config
	f := func(ver int64) map[string]any {
		return map[string]any{"version": ver, "clientManifestVersion": system.NavigationManifestVersion}
	}
	input := f(doc.Version)
	group := "ops"
	nodes := []system.NavigationNode{
		{Key: group, Kind: "group", Title: "Review"},
		{Key: "users", Kind: "page", ParentKey: &group, Title: "People", RouteID: "iam.users"},
		{Key: "menus", Kind: "page", ParentKey: &group, Title: "Navigation", RouteID: "system.menus"},
		{Key: "audit", Kind: "page", Title: "Hidden", RouteID: "audit.logins", Hidden: true},
	}
	input["items"] = []map[string]any{{"key": "users", "kind": "page", "title": "Custom", "routeId": "iam.users", "path": "/unregistered"}}
	expectEndpoint(admin, 400, http.MethodPut, editor, input)
	input["items"] = nodes
	doc = responseData[editorResponse](t, expectEndpoint(admin, 200, http.MethodPut, editor, input)).Config
	expectEndpoint(admin, 409, http.MethodPost, reset, f(doc.Version-1))
	viewer := &client{t: t, h: h}
	role := responseData[struct{ ID int64 }](t, expectEndpoint(admin, 200, http.MethodPost, "/api/v1/roles", map[string]any{
		"name": "Navigation reader", "key": "navigation_reader", "status": "active", "permissions": []string{system.PermMenuList},
	}))
	expectEndpoint(admin, 200, http.MethodPost, "/api/v1/users", map[string]any{
		"username": "nav_reader", "password": "secret12", "status": "active", "roleIds": []int64{role.ID},
	})
	viewer.login("nav_reader", "secret12")
	config := responseData[editorResponse](t, expectEndpoint(viewer, 200, http.MethodGet, editor, nil)).Config
	if len(config.Items) != 4 {
		t.Fatalf("editor items = %+v", config.Items)
	}
	menu := responseData[struct{ Items []system.NavigationNode }](t, expectEndpoint(viewer, 200, http.MethodGet, runtime, nil))
	if len(menu.Items) != 2 || menu.Items[1].RouteID != "system.menus" {
		t.Fatalf("viewer menu = %+v", menu.Items)
	}
	expectEndpoint(viewer, 403, http.MethodPut, editor, input)
	expectEndpoint(viewer, 403, http.MethodPost, reset, f(doc.Version))
	expectEndpoint(admin, 200, http.MethodPut, fmt.Sprintf("/api/v1/roles/%d/permissions", role.ID), map[string]any{"permissions": []string{system.PermMenuEdit}})
	expectEndpoint(viewer, 403, http.MethodGet, editor, nil)
	expectEndpoint(viewer, 403, http.MethodPost, reset, f(doc.Version))
	menu = responseData[struct{ Items []system.NavigationNode }](t, expectEndpoint(viewer, 200, http.MethodGet, runtime, nil))
	if len(menu.Items) != 0 {
		t.Fatal("unpermitted pages or empty groups exposed")
	}
	defaults := responseData[struct{ Items []system.NavigationNode }](t, expectEndpoint(admin, 200, http.MethodGet, runtime+"/defaults", nil))
	doc = responseData[editorResponse](t, expectEndpoint(admin, 200, http.MethodPost, reset, f(doc.Version))).Config
	if doc.Version != config.Version+1 || len(doc.Items) != len(defaults.Items) || !slices.ContainsFunc(doc.Items, func(node system.NavigationNode) bool { return node.RouteID == "iam.roles" }) {
		t.Fatalf("reset revision = %+v", doc)
	}
}

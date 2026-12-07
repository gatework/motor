package app_test

import (
	"fmt"
	"net/http"
	"testing"
)

func TestHTTP_GovernancePermissions(t *testing.T) {
	h, _ := newApp(t)
	admin := &client{t: t, h: h}
	admin.login("admin", "123456")
	role := responseData[struct{ ID int64 }](t, expectEndpoint(admin, 200, http.MethodPost, "/api/v1/roles", map[string]any{
		"key": "risk-reviewer", "name": "Risk reviewer", "status": "active", "permissions": []string{"network:firemon:list"},
	}))
	expectEndpoint(admin, 200, http.MethodPost, "/api/v1/users", map[string]any{"username": "risk-reviewer", "password": "reviewer123", "status": "active", "roleIds": []int64{role.ID}})
	viewer := &client{t: t, h: h}
	viewer.login("risk-reviewer", "reviewer123")
	base := firemonAPI + "/snapshots/851"
	expectEndpoint(viewer, 403, http.MethodGet, base+"/governance", nil)
	expectEndpoint(viewer, 403, http.MethodPost, base+"/risk-reviews", nil)
	expectEndpoint(admin, 200, http.MethodPut, fmt.Sprintf("/api/v1/roles/%d/permissions", role.ID), map[string]any{"permissions": []string{"network:firemon:list", "network:firemon:design"}})
	expectEndpoint(viewer, 404, http.MethodGet, base+"/governance", nil)
	expectEndpoint(viewer, 403, http.MethodPut, base+"/risk-settings", nil)
	expectEndpoint(viewer, 403, http.MethodPost, base+"/risk-exceptions", nil)
	expectEndpoint(viewer, 403, http.MethodPost, firemonAPI+"/risk-exceptions/275/revoke", nil)
	expectEndpoint(viewer, 400, http.MethodPost, base+"/lifecycle", map[string]any{"requestKey": "e05740e7-10dd-4318-8001-dc4f5c9f4628", "kind": "risk"})
}

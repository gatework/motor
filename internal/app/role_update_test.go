package app_test

import (
	"fmt"
	"net/http"
	"slices"
	"testing"
)

func TestHTTP_RoleMetadataPreservesIndependentGrants(t *testing.T) {
	h, _ := newApp(t)
	admin := &client{t: t, h: h}
	admin.login("admin", "123456")
	body := map[string]any{"key": "operators", "name": "Operators", "status": "active", "permissions": []string{"network:firemon:list"}}
	type role struct {
		ID          int64
		Permissions []string
	}
	r := responseData[role](t, expectEndpoint(admin, 200, http.MethodPost, "/api/v1/roles", body))
	path := fmt.Sprintf("/api/v1/roles/%d", r.ID)
	independent := []string{"network:firemon:query"}
	expectEndpoint(admin, 200, http.MethodPut, path+"/permissions", map[string]any{"permissions": independent})
	body["name"] = "Network Operators"
	delete(body, "permissions")
	preserved := responseData[role](t, expectEndpoint(admin, 200, http.MethodPut, path, body))
	if !slices.Equal(preserved.Permissions, independent) {
		t.Fatalf("metadata update returned %v", preserved.Permissions)
	}
	body["permissions"] = []string{"network:firemon:collect"}
	replaced := responseData[role](t, expectEndpoint(admin, 200, http.MethodPut, path, body))
	if !slices.Equal(replaced.Permissions, []string{"network:firemon:collect"}) {
		t.Fatalf("explicit replacement returned %v", replaced.Permissions)
	}
	body["permissions"] = []string{}
	cleared := responseData[role](t, expectEndpoint(admin, 200, http.MethodPut, path, body))
	if len(cleared.Permissions) != 0 {
		t.Fatalf("explicit clear returned %v", cleared.Permissions)
	}
}

package app_test

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/gatework/motor/internal/netops/deploy"
)

func TestHTTP_FiremonIndependentReturn(t *testing.T) {
	h, db := newApp(t)
	admin := &client{t: t, h: h}
	admin.login("admin", "123456")
	role := responseData[struct{ ID int64 }](t, expectEndpoint(admin, 200, "POST", "/api/v1/roles", map[string]any{"key": "reviewer", "name": "Reviewer", "status": "active", "permissions": []string{"network:firemon:list", "network:deploy:list", "network:deploy:query", "network:deploy:approve"}}))
	owner := responseData[struct{ ID int64 }](t, expectEndpoint(admin, 200, "POST", "/api/v1/users", map[string]any{"username": "owner", "password": "test-owner", "status": "active", "roleIds": []int64{role.ID}}))
	author := &client{t: t, h: h}
	author.login("owner", "test-owner")
	seedConsoleDevices(t, db)
	if err := db.Exec(`INSERT INTO deployments(id,title,status,request_key,payload_hash,created_by,template_id,target_count,risk) VALUES (81,'return case','draft','returned','payload',?,'firemon-policy',1,'high'),(82,'second case','draft','approved','second',?,'firemon-policy',1,'high'),(83,'outside','draft','raw','foreign',?,'',1,'high')`, owner.ID, owner.ID, owner.ID).Error; err != nil {
		t.Fatal(err)
	}
	root := firemonAPI + "/deployments"
	reason := map[string]any{"version": 1, "reason": "确认来源区域后重新申请"}
	window := map[string]any{"version": 1, "windowStart": time.Now().Add(-time.Hour), "windowEnd": time.Now().Add(time.Hour), "comment": "已核对变更依据"}
	expectEndpoint(author, 403, "PUT", root+"/81/approval", window)
	expectEndpoint(author, 403, "POST", root+"/81/return", reason)
	expectEndpoint(admin, 404, "POST", root+"/83/return", reason)
	expectEndpoint(admin, 400, "POST", root+"/81/return", map[string]any{"version": 1, "reason": "   "})
	expectEndpoint(admin, 409, "POST", root+"/81/return", map[string]any{"version": 2, "reason": "review"})
	expectEndpoint(admin, 200, "POST", root+"/81/return", reason)
	expectEndpoint(admin, 409, "PUT", root+"/81/approval", window)
	expectEndpoint(admin, 409, "POST", root+"/81/return", reason)
	expectEndpoint(admin, 200, "PUT", root+"/82/approval", window)
	expectEndpoint(admin, 409, "POST", root+"/82/return", map[string]any{"version": 2, "reason": "late"})
	page := responseData[deploy.ReviewPage](t, expectEndpoint(author, 200, http.MethodGet, root+"/workspace?mine=true", nil))
	if page.Count != 2 || len(page.List) != 2 || len(page.Actors) != 2 {
		t.Fatalf("workspace count=%d orders=%d actors=%d", page.Count, len(page.List), len(page.Actors))
	}
	d := responseData[deploy.Detail](t, expectEndpoint(author, 200, "GET", fmt.Sprintf("%s/%d", root, 81), nil))
	if d.Status != deploy.StatusReturned || d.Version != 2 || len(d.Events) != 1 || d.Events[0].Action != "return" || d.Events[0].Detail != reason["reason"] {
		t.Fatalf("returned order = %+v", d)
	}
}

package app_test

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/gatework/motor/internal/config"
	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/deploy"
	"github.com/gatework/motor/internal/platform/page"
)

const firemonAPI = "/api/v1/netops/firemon"

func seedConsoleDevices(t *testing.T, db *gorm.DB) {
	t.Helper()
	err := db.Exec(`INSERT INTO devices(id,ip,name,type,role) VALUES
		(810,'192.0.2.10','test-firewall','firemon','firemon'),
		(811,'192.0.2.11','test-router','router','edge');
		INSERT INTO firemon_appliances(id,device_id,name,vendor) VALUES (901,810,'test-firewall','hillstone')`).Error
	if err != nil {
		t.Fatal(err)
	}
}

func TestHTTP_FiremonScopedReview(t *testing.T) {
	h, db := newApp(t, func(cfg *config.Config) { cfg.Deploy.Enabled = true })
	c := &client{t: t, h: h}
	c.login("admin", "123456")
	seedConsoleDevices(t, db)
	if err := db.Exec(`INSERT INTO deployments(id,title,status,request_key,payload_hash,created_by,template_id,target_count) VALUES
		(71,'first firewall','draft','1','one',21,'firemon-policy',1),
		(72,'wireless','draft','2','two',21,'wireless-client',1),
		(73,'second firewall','draft','3','three',21,'firemon-policy',1),
		(74,'raw script','draft','4','four',21,'',1);
		INSERT INTO deployment_targets(id,deployment_id,device_id,device_ip,profile,script,script_sha256,command_count,status) VALUES
		(171,71,810,'192.0.2.10','hillstone','line a','a',1,'pending'),
		(172,72,811,'192.0.2.11','h3c','line b','b',1,'pending'),
		(173,73,810,'192.0.2.10','hillstone','line c','c',1,'pending'),
		(174,74,811,'192.0.2.11','h3c','line d','d',1,'pending');
		INSERT INTO deployment_receipts(target_id,step,command,output,written,complete) VALUES (171,1,'show','firewall receipt',1,true),(172,1,'show','wireless receipt',1,true)`).Error; err != nil {
		t.Fatal(err)
	}

	root := firemonAPI + "/deployments"
	list := func(url string) page.Result[deploy.Deployment] {
		return responseData[page.Result[deploy.Deployment]](t, expectEndpoint(c, 200, http.MethodGet, url, nil))
	}
	for i, want := range []int64{73, 71} {
		got := list(fmt.Sprintf("%s?pageSize=1&pageIndex=%d&status=draft", root, i+1))
		if got.Count != 2 || len(got.List) != 1 || got.List[0].ID != want {
			t.Fatalf("page %d = %+v", i+1, got)
		}
	}
	if got := list(root + "?keyword=wireless&templateId=wireless-client"); got.Count != 0 {
		t.Fatalf("foreign list = %+v", got)
	}
	if got := list("/api/v1/netops/deployments"); got.Count != 4 {
		t.Fatalf("generic list = %+v", got)
	}
	options := responseData[struct{ Enabled bool }](t, expectEndpoint(c, 200, http.MethodGet, root+"/options", nil))
	if !options.Enabled {
		t.Fatal("missing deploy options")
	}
	detail := responseData[deploy.Detail](t, expectEndpoint(c, 200, http.MethodGet, root+"/71", nil))
	if len(detail.Targets) != 1 || detail.Targets[0].ID != 171 {
		t.Fatalf("wrong targets: %+v", detail.Targets)
	}
	receipt := responseData[deploy.TargetDetail](t, expectEndpoint(c, 200, http.MethodGet, root+"/71/targets/171", nil))
	if len(receipt.Receipts) != 1 || receipt.Receipts[0].Output != "firewall receipt" {
		t.Fatalf("wrong receipts: %+v", receipt)
	}
	now := time.Now().UTC()
	window := deploy.Approval{Version: 1, WindowStart: now.Add(-time.Minute), WindowEnd: now.Add(time.Hour)}
	for _, foreign := range []int{72, 74} {
		path := fmt.Sprintf("%s/%d", root, foreign)
		expectEndpoint(c, 404, http.MethodGet, path, nil)
		expectEndpoint(c, 404, http.MethodPut, path+"/approval", window)
		expectEndpoint(c, 404, http.MethodPost, path+"/execute", map[string]int{"version": 1})
		expectEndpoint(c, 404, http.MethodPost, path+"/cancel", nil)
		expectEndpoint(c, 404, http.MethodGet, fmt.Sprintf("%s/targets/%d", path, foreign+100), nil)
	}
	expectEndpoint(c, 404, http.MethodGet, root+"/71/targets/172", nil)
	expectEndpoint(c, 404, http.MethodGet, root+"/71/targets/173", nil)
	expectEndpoint(c, 409, http.MethodPost, root+"/71/execute", map[string]int{"version": 1})
	approved := responseData[deploy.Deployment](t, expectEndpoint(c, 200, http.MethodPut, root+"/71/approval", window))
	if approved.Version != 2 || approved.ApprovedBy == nil {
		t.Fatalf("approval = %+v", approved)
	}
	expectEndpoint(c, 409, http.MethodPut, root+"/71/approval", window)
	expectEndpoint(c, 409, http.MethodPost, root+"/71/execute", map[string]int{"version": 1})
	expectEndpoint(c, 200, http.MethodPost, root+"/71/execute", map[string]int{"version": 2})
	expectEndpoint(c, 200, http.MethodPost, root+"/71/cancel", nil)
	finished := responseData[deploy.Detail](t, expectEndpoint(c, 200, http.MethodGet, root+"/71", nil))
	if finished.Status != deploy.StatusCancelled || len(finished.Events) != 3 {
		t.Fatalf("final state %s, events %+v", finished.Status, finished.Events)
	}
}

func TestHTTP_FiremonConnectionAndPermissions(t *testing.T) {
	h, db := newApp(t)
	seedConsoleDevices(t, db)
	admin := &client{t: t, h: h}
	admin.login("admin", "123456")
	// A disabled executor still conceals unrelated policy IDs on domain routes.
	expectEndpoint(admin, 404, http.MethodPost, firemonAPI+"/deployments/999/execute", map[string]int{"version": 1})
	expectEndpoint(admin, 503, http.MethodPost, "/api/v1/netops/deployments/999/execute", map[string]int{"version": 1})
	route := firemonAPI + "/appliances/901/connection"
	in := access.ConnectionInput{Profile: "hillstone", Protocol: "ssh", Port: 2022}
	start := responseData[access.Connection](t, expectEndpoint(admin, 200, http.MethodGet, route, nil))
	if start.DeviceID != 810 || start.Version != 0 {
		t.Fatalf("initial connection = %+v", start)
	}
	changed := responseData[access.Connection](t, expectEndpoint(admin, 200, http.MethodPut, route, in))
	if changed.DeviceID != 810 || changed.Port != 2022 || changed.Version != 1 {
		t.Fatalf("updated connection = %+v", changed)
	}
	orig := responseData[access.Connection](t, expectEndpoint(admin, 200, http.MethodGet, "/api/v1/netops/devices/810/connection", nil))
	if orig != changed {
		t.Fatalf("inventory %v appliance %v", orig, changed)
	}
	expectEndpoint(admin, 409, http.MethodPut, route, in)
	expectEndpoint(admin, 404, http.MethodGet, firemonAPI+"/appliances/811/connection", nil)
	expectEndpoint(admin, 404, http.MethodPut, firemonAPI+"/appliances/811/connection", in)
	role := responseData[struct{ ID int64 }](t, expectEndpoint(admin, 200, http.MethodPost, "/api/v1/roles", map[string]any{"key": "console-reader", "name": "Firewall Reader", "status": "active", "permissions": []string{"network:firemon:list"}}))
	expectEndpoint(admin, 200, http.MethodPost, "/api/v1/users", map[string]any{"username": "console-reader", "password": "reader123", "status": "active", "roleIds": []int64{role.ID}})
	viewer := &client{t: t, h: h}
	viewer.login("console-reader", "reader123")
	grants := func(keys ...string) {
		expectEndpoint(admin, 200, http.MethodPut, fmt.Sprintf("/api/v1/roles/%d/permissions", role.ID), map[string]any{"permissions": keys})
	}
	expectEndpoint(viewer, 403, http.MethodGet, route, nil)
	expectEndpoint(viewer, 403, http.MethodPut, route, in)
	expectEndpoint(viewer, 403, http.MethodGet, firemonAPI+"/deployments", nil)
	grants("network:device:query", "network:device:connection", "network:deploy:list")
	expectEndpoint(viewer, 403, http.MethodGet, route, nil)
	expectEndpoint(viewer, 403, http.MethodPut, route, in)
	expectEndpoint(viewer, 403, http.MethodGet, firemonAPI+"/deployments/options", nil)
	grants("network:firemon:list", "network:device:query", "network:deploy:list")
	expectEndpoint(viewer, 200, http.MethodGet, route, nil)
	expectEndpoint(viewer, 200, http.MethodGet, firemonAPI+"/deployments", nil)
	expectEndpoint(viewer, 403, http.MethodPut, route, in)
	expectEndpoint(viewer, 403, http.MethodPost, firemonAPI+"/deployments/72/cancel", nil)
}

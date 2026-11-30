package device_test

import (
	"errors"
	"testing"

	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/database/dbtest"
)

func TestAssignGroup_RechecksVersionsAndRestoresAuto(t *testing.T) {
	t.Parallel()
	db := dbtest.New(t)
	ctx := t.Context()
	groups := device.NewGroups(db)
	parent, err := groups.Create(ctx, 1, device.GroupInput{Code: "region", Name: "Region", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	child, err := groups.Create(ctx, 1, device.GroupInput{Code: "site", Name: "Site", ParentID: &parent.ID, Marker: "site", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`INSERT INTO devices(ip, name, tags) VALUES ('192.0.2.1','SITE-1','{critical}'), ('192.0.2.2','other','{}')`).Error; err != nil {
		t.Fatal(err)
	}
	svc := device.NewService(db)
	list, err := svc.List(ctx, device.Filter{})
	if err != nil || len(list.List) != 2 {
		t.Fatalf("list = %+v, %v", list, err)
	}
	selection := []device.Version{{ID: list.List[1].ID, Version: 1}, {ID: list.List[0].ID, Version: 1}}
	assignment := device.GroupAssignment{Devices: selection, GroupSource: device.SourceManual, GroupID: &parent.ID}
	if n, err := svc.AssignGroup(ctx, 1, assignment); err != nil || n != 2 {
		t.Fatalf("manual = %d, %v", n, err)
	}
	assignment.GroupSource, assignment.GroupID = device.SourceAuto, nil
	selection[1].Version = 2
	if _, err := svc.AssignGroup(ctx, 1, assignment); !errors.Is(err, device.ErrConflict) {
		t.Fatalf("stale assignment = %v", err)
	}
	d, err := svc.Get(ctx, selection[1].ID)
	if err != nil || d.Version != 2 || d.GroupSource != device.SourceManual || d.GroupName != "Region" {
		t.Fatalf("after conflict = %+v, %v", d, err)
	}
	selection[0].Version = 2
	if n, err := svc.AssignGroup(ctx, 1, assignment); err != nil || n != 2 {
		t.Fatalf("auto = %d, %v", n, err)
	}
	list, err = svc.List(ctx, device.Filter{Tag: "critical", GroupID: parent.ID, Keyword: "site"})
	if err != nil || list.Count != 1 || list.List[0].GroupID == nil || *list.List[0].GroupID != child.ID || list.List[0].GroupName != "Site" {
		t.Fatalf("auto classified page = %+v, %v", list, err)
	}
	tree, err := groups.Tree(ctx)
	if err != nil || tree.TotalDeviceCount != 2 || tree.UngroupedDeviceCount != 1 || len(tree.Items) != 1 || tree.Items[0].DirectDeviceCount != 0 || tree.Items[0].DeviceCount != 1 || tree.Items[0].Children[0].DirectDeviceCount != 1 {
		t.Fatalf("group tree = %+v, %v", tree, err)
	}
}

package app_test

import (
	"testing"

	"gorm.io/gorm"

	"github.com/gatework/motor/internal/iam"
	"github.com/gatework/motor/internal/job"
	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/circuit"
	"github.com/gatework/motor/internal/netops/deploy"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/netops/diagnostic"
	"github.com/gatework/motor/internal/netops/fabric"
	"github.com/gatework/motor/internal/netops/firemon"
	"github.com/gatework/motor/internal/netops/wireless"
	"github.com/gatework/motor/internal/platform/database/dbtest"
	"github.com/gatework/motor/internal/system"
)

func TestModels_MatchSchema(t *testing.T) {
	t.Parallel()
	db := dbtest.New(t)
	models := []any{
		&iam.User{}, &iam.Role{}, &iam.UserRole{}, &iam.PermissionNode{}, &iam.RolePermission{},
		&iam.Department{}, &iam.Post{}, &iam.UserMFA{}, &iam.RecoveryCode{}, &iam.RecoveryRequest{},
		&system.Dictionary{}, &system.Entry{}, &system.Setting{}, &system.NavigationConfig{}, &system.LoginLog{}, &system.OperationLog{},
		&job.Job{}, &job.Run{},
		&device.Device{}, &device.Group{}, &device.SyncState{},
		&circuit.Circuit{},
		&access.ConnectionSetting{}, &access.Lease{}, &access.QuarantineRelease{}, &access.FabricLock{},
		&diagnostic.Run{},
		&deploy.Deployment{}, &deploy.Target{}, &deploy.Receipt{}, &deploy.Event{},
		&wireless.Collection{}, &wireless.Coverage{}, &wireless.AccessPoint{},
		&wireless.Radio{}, &wireless.BSS{}, &wireless.Client{},
		&fabric.Fabric{}, &fabric.RuleSet{}, &fabric.Rule{}, &fabric.Member{}, &fabric.Observation{},
		&fabric.Collection{}, &fabric.CollectionTarget{}, &fabric.Assessment{}, &fabric.Finding{},
		&fabric.Change{}, &fabric.ChangeTarget{}, &fabric.Receipt{},
		&firemon.Domain{}, &firemon.PolicyContext{}, &firemon.Confirmation{},
		&firemon.Appliance{}, &firemon.Cluster{}, &firemon.Instance{}, &firemon.Snapshot{},
		&firemon.Object{}, &firemon.ObjectRef{}, &firemon.Import{}, &firemon.Collection{},
		&firemon.CollectionSchedule{}, &firemon.CollectionTarget{}, &firemon.Request{}, &firemon.Analysis{}, &firemon.Draft{}, &firemon.LifecycleJob{},
	}
	for _, m := range models {
		parsed := &gorm.Statement{DB: db}
		if err := parsed.Parse(m); err != nil {
			t.Fatalf("parse %T: %v", m, err)
		}
		stmt := parsed.Schema
		if !db.Migrator().HasTable(stmt.Table) {
			t.Errorf("%T: table %s does not exist", m, stmt.Table)
			continue
		}
		cols, err := db.Migrator().ColumnTypes(m)
		if err != nil {
			t.Fatalf("columns of %s: %v", stmt.Table, err)
		}
		have := make(map[string]bool, len(cols))
		for _, c := range cols {
			have[c.Name()] = true
		}
		for _, f := range stmt.Fields {
			if !f.IgnoreMigration && f.DBName != "" && !have[f.DBName] {
				t.Errorf("%T: column %s.%s does not exist", m, stmt.Table, f.DBName)
			}
		}
	}
}

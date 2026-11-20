package app

import (
	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/circuit"
	"github.com/gatework/motor/internal/netops/deploy"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/netops/diagnostic"
	"github.com/gatework/motor/internal/netops/fabric"
	"github.com/gatework/motor/internal/netops/firewall"
	"github.com/gatework/motor/internal/iam"
	"github.com/gatework/motor/internal/job"
	"github.com/gatework/motor/internal/system"
	"github.com/gatework/motor/internal/netops/wireless"
)

// Models lists every GORM model. A test checks each against the migrated
// schema, so a model and its table cannot drift apart unnoticed.
func Models() []any {
	models := []any{
		&iam.User{}, &iam.Role{}, &iam.UserRole{}, &iam.PermissionNode{}, &iam.RolePermission{},
		&iam.Department{}, &iam.Post{}, &iam.UserMFA{}, &iam.RecoveryCode{},
		&system.Dictionary{}, &system.Entry{}, &system.Setting{}, &system.LoginLog{}, &system.OperationLog{},
		&job.Job{}, &job.Run{},
		&device.Device{}, &device.Group{}, &device.SyncState{},
		&circuit.Circuit{},
		&access.ConnectionSetting{}, &access.Lease{}, &access.FabricLock{},
		&diagnostic.Run{},
		&deploy.Deployment{}, &deploy.Target{}, &deploy.Receipt{}, &deploy.Event{},
		&wireless.Collection{}, &wireless.Coverage{}, &wireless.AccessPoint{},
		&wireless.Radio{}, &wireless.BSS{}, &wireless.Client{},
		&fabric.Fabric{}, &fabric.RuleSet{}, &fabric.Rule{}, &fabric.Member{}, &fabric.Observation{},
		&fabric.Collection{}, &fabric.CollectionTarget{}, &fabric.Assessment{}, &fabric.Finding{},
		&fabric.Change{}, &fabric.ChangeTarget{}, &fabric.Receipt{},
	}
	return append(models, firewall.Models()...)
}

package app

import (
	"github.com/gatework/motor/internal/iam"
	"github.com/gatework/motor/internal/job"
	"github.com/gatework/motor/internal/netops"
	"github.com/gatework/motor/internal/system"
)

// Models lists every GORM model. A test checks each against the migrated
// schema, so a model and its table cannot drift apart unnoticed.
func Models() []any {
	models := []any{
		&iam.User{}, &iam.Role{}, &iam.UserRole{}, &iam.PermissionNode{}, &iam.RolePermission{},
		&iam.Department{}, &iam.Post{}, &iam.UserMFA{}, &iam.RecoveryCode{},
		&system.Dictionary{}, &system.Entry{}, &system.Setting{}, &system.LoginLog{}, &system.OperationLog{},
		&job.Job{}, &job.Run{},
	}
	return append(models, netops.Models()...)
}

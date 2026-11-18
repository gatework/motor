package iam

import (
	"time"

	"gorm.io/gorm"
)

// Status is whether an account, role, department or post is in use.
type Status string

// Statuses.
const (
	StatusActive   Status = "active"
	StatusDisabled Status = "disabled"
)

// Valid reports whether s is a known status.
func (s Status) Valid() bool {
	switch s {
	case StatusActive, StatusDisabled:
		return true
	}
	return false
}

// User is an operator account.
type User struct {
	ID           int64
	Username     string
	PasswordHash string
	Name         string
	Email        string
	Phone        string
	Avatar       string
	DepartmentID *int64
	PostID       *int64
	Status       Status
	Remark       string
	AuthVersion  int64
	CreatedBy    *int64
	UpdatedBy    *int64
	CreatedAt    time.Time
	UpdatedAt    time.Time
	DeletedAt    gorm.DeletedAt
}

// TableName implements gorm's tabler.
func (User) TableName() string { return "users" }

// Role is a named set of permission keys.
type Role struct {
	ID        int64
	Key       string
	Name      string
	Sort      int
	Status    Status
	Remark    string
	Builtin   bool
	CreatedBy *int64
	UpdatedBy *int64
	CreatedAt time.Time
	UpdatedAt time.Time
	DeletedAt gorm.DeletedAt
}

// TableName implements gorm's tabler.
func (Role) TableName() string { return "roles" }

// UserRole puts a user in a role.
type UserRole struct {
	UserID int64 `gorm:"primaryKey"`
	RoleID int64 `gorm:"primaryKey"`
}

// TableName implements gorm's tabler.
func (UserRole) TableName() string { return "user_roles" }

// PermissionNode is one row of the permission tree.
type PermissionNode struct {
	Key       string `gorm:"primaryKey"`
	ParentKey *string
	Name      string
	Sort      int
}

// TableName implements gorm's tabler.
func (PermissionNode) TableName() string { return "permissions" }

// RolePermission grants a permission key to a role.
type RolePermission struct {
	RoleID        int64  `gorm:"primaryKey"`
	PermissionKey string `gorm:"primaryKey"`
}

// TableName implements gorm's tabler.
func (RolePermission) TableName() string { return "role_permissions" }

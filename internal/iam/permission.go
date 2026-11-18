package iam

import "github.com/gatework/motor/internal/platform/authz"

// Permission keys owned by iam.
const (
	PermSystem = "system"

	PermUserList   = "system:user:list"
	PermUserQuery  = "system:user:query"
	PermUserCreate = "system:user:create"
	PermUserEdit   = "system:user:edit"
	PermUserRemove = "system:user:remove"
	PermUserReset  = "system:user:reset"

	PermRoleList   = "system:role:list"
	PermRoleQuery  = "system:role:query"
	PermRoleCreate = "system:role:create"
	PermRoleEdit   = "system:role:edit"
	PermRoleRemove = "system:role:remove"

	PermDepartmentList   = "system:department:list"
	PermDepartmentCreate = "system:department:create"
	PermDepartmentEdit   = "system:department:edit"
	PermDepartmentRemove = "system:department:remove"

	PermPostList   = "system:post:list"
	PermPostCreate = "system:post:create"
	PermPostEdit   = "system:post:edit"
	PermPostRemove = "system:post:remove"

	PermPermissionList = "system:permission:list"
)

// Permissions returns the permission tree nodes iam declares, including
// the "system" module root that other system packages hang under.
func Permissions() []authz.Permission {
	out := []authz.Permission{{Key: PermSystem, Name: "系统管理", Sort: 90}}
	out = append(out, authz.Resource(PermSystem, "system:user", "用户管理", 1,
		authz.ActionList, authz.ActionQuery, authz.ActionCreate, authz.ActionEdit, authz.ActionRemove,
		authz.Action{Name: "reset", Label: "重置密码"})...)
	out = append(out, authz.Resource(PermSystem, "system:role", "角色管理", 2,
		authz.ActionList, authz.ActionQuery, authz.ActionCreate, authz.ActionEdit, authz.ActionRemove)...)
	out = append(out, authz.Resource(PermSystem, "system:department", "部门管理", 3,
		authz.ActionList, authz.ActionCreate, authz.ActionEdit, authz.ActionRemove)...)
	out = append(out, authz.Resource(PermSystem, "system:post", "岗位管理", 4,
		authz.ActionList, authz.ActionCreate, authz.ActionEdit, authz.ActionRemove)...)
	out = append(out, authz.Resource(PermSystem, "system:permission", "权限树", 5, authz.ActionList)...)
	return out
}

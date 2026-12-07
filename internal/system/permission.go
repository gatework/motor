package system

import "github.com/gatework/motor/internal/platform/authz"

// Permission keys owned by system. They hang under the "system" module
// root that iam declares.
const (
	PermDictionaryList   = "system:dictionary:list"
	PermDictionaryCreate = "system:dictionary:create"
	PermDictionaryEdit   = "system:dictionary:edit"
	PermDictionaryRemove = "system:dictionary:remove"

	PermSettingList = "system:setting:list"
	PermSettingEdit = "system:setting:edit"

	PermAuditList   = "system:audit:list"
	PermAuditRemove = "system:audit:remove"

	PermMenuList = "system:menu:list"
	PermMenuEdit = "system:menu:edit"

	PermHostView  = "system:host:view"
	PermRouteList = "system:route:list"
)

// Permissions returns the permission tree nodes system declares.
func Permissions() []authz.Permission {
	var out []authz.Permission
	out = append(out, authz.Resource("system", "system:dictionary", "字典管理", 10,
		authz.ActionList, authz.ActionCreate, authz.ActionEdit, authz.ActionRemove)...)
	out = append(out, authz.Resource("system", "system:setting", "参数设置", 11,
		authz.ActionList, authz.ActionEdit)...)
	out = append(out, authz.Resource("system", "system:audit", "审计日志", 12,
		authz.ActionList, authz.Action{Name: "remove", Label: "清理"})...)
	out = append(out, authz.Resource("system", "system:host", "服务监控", 13,
		authz.Action{Name: "view", Label: "查看"})...)
	out = append(out, authz.Resource("system", "system:route", "接口目录", 14, authz.ActionList)...)
	out = append(out, authz.Resource("system", "system:menu", "菜单管理", 15, authz.ActionList, authz.ActionEdit)...)
	return out
}

package system

import (
	"slices"

	"github.com/casbin/casbin/v3/util"
)

// defaultNavigation builds a new document so one editor cannot change the
// defaults observed by another. IDs are the console's stable route references.
func defaultNavigation() []NavigationNode {
	groups := []struct {
		key, title, icon string
		pages            [][4]string
	}{
		{"system", "系统管理", "setting", [][4]string{
			{"users", "iam.users", "用户管理", "user"}, {"departments", "iam.departments", "部门管理", "apartment"},
			{"roles", "iam.roles", "角色管理", "team"}, {"permissions", "iam.permissions", "权限目录", "safety"},
			{"menus", "system.menus", "菜单管理", "appstore"},
		}},
		{"audit", "审计中心", "audit", [][4]string{
			{"operations", "audit.operations", "操作日志", "file"}, {"logins", "audit.logins", "登录日志", "login"},
		}},
	}
	orders := map[string]int{"users": 10, "departments": 15, "roles": 20, "permissions": 30, "menus": 40, "operations": 10, "logins": 20}
	var items []NavigationNode
	for i, g := range groups {
		items = append(items, NavigationNode{Key: g.key, Kind: "group", Title: g.title, Icon: g.icon, Sort: (i + 1) * 10})
		for _, p := range g.pages {
			items = append(items, NavigationNode{Key: p[0], ParentKey: &g.key, Kind: "page", RouteID: p[1], Title: p[2], Icon: p[3], Sort: orders[p[0]]})
		}
	}
	return items
}

// publishedNavigation returns visible pages plus their visible ancestors for
// the caller. Menu visibility never grants access to an API.
func publishedNavigation(items []NavigationNode, grants []string) []NavigationNode {
	byKey := make(map[string]NavigationNode, len(items))
	for _, n := range items {
		byKey[n.Key] = n
	}
	keep := make(map[string]bool, len(items))
	for _, node := range items {
		if node.Kind != "page" || !canNavigate(node.RouteID, grants) {
			continue
		}
		branch := make([]string, 0, 3)
		for !node.Hidden && len(branch) < 3 {
			branch = append(branch, node.Key)
			if node.ParentKey == nil {
				for _, key := range branch {
					keep[key] = true
				}
				break
			}
			var exists bool
			node, exists = byKey[*node.ParentKey]
			if !exists || node.Kind != "group" {
				break
			}
		}
	}
	out := make([]NavigationNode, 0, len(keep))
	for _, node := range items {
		if keep[node.Key] {
			out = append(out, node)
		}
	}
	return out
}

func canNavigate(id string, grants []string) bool {
	has := func(key string) bool {
		return slices.ContainsFunc(grants, func(grant string) bool { return util.KeyMatch(key, grant) })
	}
	switch id {
	case "iam.users":
		return has("system:user:list")
	case "iam.roles":
		return has("system:role:list")
	case "iam.departments":
		return has("system:department:list")
	case "iam.permissions":
		return has("system:permission:list")
	case "system.menus":
		return has(PermMenuList)
	case "audit.operations", "audit.logins":
		return has(PermAuditList)
	default:
		return false
	}
}

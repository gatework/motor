package authz

// Action is one verb on a resource, such as {"list", "查看"}.
type Action struct {
	Name  string
	Label string
}

// Common actions.
var (
	ActionList   = Action{"list", "查看"}
	ActionQuery  = Action{"query", "详情"}
	ActionCreate = Action{"create", "新增"}
	ActionEdit   = Action{"edit", "修改"}
	ActionRemove = Action{"remove", "删除"}
	ActionExport = Action{"export", "导出"}
)

// Resource returns the permission node for resource and one child node per
// action. key is module:resource, for example "network:circuit".
func Resource(parent, key, label string, sort int, actions ...Action) []Permission {
	out := make([]Permission, 0, len(actions)+1)
	out = append(out, Permission{Key: key, Parent: parent, Name: label, Sort: sort})
	for i, a := range actions {
		out = append(out, Permission{Key: key + ":" + a.Name, Parent: key, Name: a.Label, Sort: i})
	}
	return out
}

package iam

import (
	"context"
	"fmt"
	"slices"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/page"
)

// Errors returned by role management.
var (
	ErrRoleNotFound      = apperr.New(apperr.KindNotFound, "iam.role_not_found", "角色不存在")
	ErrRoleKeyTaken      = apperr.New(apperr.KindConflict, "iam.role_key_taken", "角色标识已存在")
	ErrBuiltinRole       = apperr.New(apperr.KindForbidden, "iam.builtin_role", "内置角色不能修改权限或删除")
	ErrUnknownPermission = apperr.New(apperr.KindInvalid, "iam.unknown_permission", "包含不存在的权限")
)

// RoleView is a role as administrators see it.
type RoleView struct {
	ID          int64     `json:"id"`
	Key         string    `json:"key"`
	Name        string    `json:"name"`
	Sort        int       `json:"sort"`
	Status      Status    `json:"status"`
	Remark      string    `json:"remark"`
	Builtin     bool      `json:"builtin"`
	Permissions []string  `json:"permissions,omitempty"`
	CreatedAt   time.Time `json:"createdAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

// RoleInput is the editable part of a role.
type RoleInput struct {
	Key         string   `json:"key" binding:"required,max=64"`
	Name        string   `json:"name" binding:"required,max=64"`
	Sort        int      `json:"sort"`
	Status      Status   `json:"status" binding:"required,oneof=active disabled"`
	Remark      string   `json:"remark" binding:"max=500"`
	Permissions []string `json:"permissions" binding:"max=2000"`
}

// RoleFilter selects roles for a list.
type RoleFilter struct {
	page.Query

	Keyword string `form:"keyword"`
	Status  Status `form:"status"`
}

// Roles manages roles and their permission keys.
type Roles struct {
	db    *gorm.DB
	guard *authz.Guard
}

// NewRoles returns the role service.
func NewRoles(db *gorm.DB, guard *authz.Guard) *Roles {
	return &Roles{db: db, guard: guard}
}

// List returns one page of roles ordered by sort.
func (s *Roles) List(ctx context.Context, f RoleFilter) (page.Result[RoleView], error) {
	q := s.db.WithContext(ctx).Model(&Role{})
	if f.Keyword != "" {
		like := database.Like(f.Keyword)
		q = q.Where("key ILIKE ? OR name ILIKE ?", like, like)
	}
	if f.Status != "" {
		q = q.Where("status = ?", f.Status)
	}
	res, err := database.Paginate[Role](q.Order("sort, id"), f.Query)
	if err != nil {
		return page.Result[RoleView]{}, fmt.Errorf("iam: list roles: %w", err)
	}
	return page.Map(res, roleView), nil
}

// Options returns every active role for pickers.
func (s *Roles) Options(ctx context.Context) ([]RoleView, error) {
	var rows []Role
	if err := s.db.WithContext(ctx).Where("status = ?", StatusActive).Order("sort, id").Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("iam: role options: %w", err)
	}
	out := make([]RoleView, 0, len(rows))
	for _, r := range rows {
		out = append(out, roleView(r))
	}
	return out, nil
}

// Get returns a role with its permission keys.
func (s *Roles) Get(ctx context.Context, id int64) (RoleView, error) {
	db := s.db.WithContext(ctx)
	var r Role
	if err := db.Take(&r, id).Error; err != nil {
		return RoleView{}, notFound(err, ErrRoleNotFound)
	}
	v := roleView(r)
	if err := db.Model(&RolePermission{}).Where("role_id = ?", id).Order("permission_key").
		Pluck("permission_key", &v.Permissions).Error; err != nil {
		return RoleView{}, fmt.Errorf("iam: role permissions: %w", err)
	}
	if v.Permissions == nil {
		v.Permissions = []string{}
	}
	return v, nil
}

// Create adds a role with its permission keys.
func (s *Roles) Create(ctx context.Context, actor int64, in RoleInput) (RoleView, error) {
	r := Role{Key: in.Key, Name: in.Name, Sort: in.Sort, Status: in.Status, Remark: in.Remark, CreatedBy: &actor, UpdatedBy: &actor}
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&r).Error; err != nil {
			return roleWriteError(err)
		}
		return s.replacePermissions(tx, r.ID, in.Permissions)
	})
	if err != nil {
		return RoleView{}, err
	}
	if err := s.guard.Invalidate(ctx); err != nil {
		return RoleView{}, err
	}
	return s.Get(ctx, r.ID)
}

// Update edits a role. Omitted grants retain their current values. An explicit
// list replaces them, including an empty list. Built-in grants are immutable.
func (s *Roles) Update(ctx context.Context, actor, id int64, in RoleInput) (RoleView, error) {
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var cur Role
		if err := tx.Take(&cur, id).Error; err != nil {
			return notFound(err, ErrRoleNotFound)
		}
		if cur.Builtin && (in.Key != cur.Key || in.Status != StatusActive) {
			return ErrBuiltinRole
		}
		err := tx.Model(&Role{}).Where("id = ?", id).Updates(map[string]any{
			"key": in.Key, "name": in.Name, "sort": in.Sort, "status": in.Status, "remark": in.Remark,
			"updated_by": actor, "updated_at": time.Now(),
		}).Error
		if err != nil {
			return roleWriteError(err)
		}
		if cur.Builtin || in.Permissions == nil {
			return nil
		}
		return s.replacePermissions(tx, id, in.Permissions)
	})
	if err != nil {
		return RoleView{}, err
	}
	if err := s.guard.Invalidate(ctx); err != nil {
		return RoleView{}, err
	}
	return s.Get(ctx, id)
}

// SetPermissions replaces a role's grants without changing its other fields.
func (s *Roles) SetPermissions(ctx context.Context, id int64, permissions []string) error {
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var role Role
		if err := tx.Select("id", "builtin").Clauses(clause.Locking{Strength: "UPDATE"}).Take(&role, id).Error; err != nil {
			return notFound(err, ErrRoleNotFound)
		}
		if role.Builtin {
			return ErrBuiltinRole
		}
		return s.replacePermissions(tx, id, permissions)
	})
	if err != nil {
		return err
	}
	return s.guard.Invalidate(ctx)
}

// SetStatus enables or disables a role.
func (s *Roles) SetStatus(ctx context.Context, actor, id int64, status Status) error {
	res := s.db.WithContext(ctx).Model(&Role{}).Where("id = ? AND NOT builtin", id).
		Updates(map[string]any{"status": status, "updated_by": actor, "updated_at": time.Now()})
	if err := database.Affected(res, ErrBuiltinRole.WithMessage("角色不存在或为内置角色")); err != nil {
		return err
	}
	return s.guard.Invalidate(ctx)
}

// Delete removes roles. Built-in roles cannot be removed.
func (s *Roles) Delete(ctx context.Context, ids []int64) error {
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var builtin int64
		if err := tx.Model(&Role{}).Where("id IN ? AND builtin", ids).Count(&builtin).Error; err != nil {
			return fmt.Errorf("iam: check builtin roles: %w", err)
		}
		if builtin > 0 {
			return ErrBuiltinRole
		}
		if err := tx.Where("role_id IN ?", ids).Delete(&UserRole{}).Error; err != nil {
			return fmt.Errorf("iam: delete role members: %w", err)
		}
		if err := tx.Where("role_id IN ?", ids).Delete(&RolePermission{}).Error; err != nil {
			return fmt.Errorf("iam: delete role grants: %w", err)
		}
		if err := tx.Where("id IN ?", ids).Delete(&Role{}).Error; err != nil {
			return fmt.Errorf("iam: delete roles: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return s.guard.Invalidate(ctx)
}

func roleView(r Role) RoleView {
	return RoleView{
		ID: r.ID, Key: r.Key, Name: r.Name, Sort: r.Sort, Status: r.Status,
		Remark: r.Remark, Builtin: r.Builtin, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
	}
}

func roleWriteError(err error) error {
	if database.IsDuplicate(err) {
		return ErrRoleKeyTaken
	}
	return fmt.Errorf("iam: write role: %w", err)
}

// PermissionTreeNode is a node of the permission tree as the role editor
// shows it.
type PermissionTreeNode struct {
	Key      string                `json:"key"`
	Name     string                `json:"name"`
	Children []*PermissionTreeNode `json:"children"`
}

// PermissionTree returns the permission tree without the root grant "*",
// which only built-in roles hold.
func (s *Roles) PermissionTree(ctx context.Context) ([]*PermissionTreeNode, error) {
	var rows []PermissionNode
	if err := s.db.WithContext(ctx).Where("key <> ?", authz.All).Order("sort, key").Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("iam: permission tree: %w", err)
	}
	nodes := make(map[string]*PermissionTreeNode, len(rows))
	for _, r := range rows {
		nodes[r.Key] = &PermissionTreeNode{Key: r.Key, Name: r.Name, Children: []*PermissionTreeNode{}}
	}
	roots := []*PermissionTreeNode{}
	for _, r := range rows {
		n := nodes[r.Key]
		if r.ParentKey != nil {
			if p, ok := nodes[*r.ParentKey]; ok {
				p.Children = append(p.Children, n)
				continue
			}
		}
		roots = append(roots, n)
	}
	return roots, nil
}

func (s *Roles) replacePermissions(tx *gorm.DB, roleID int64, keys []string) error {
	keys = slices.Clone(keys)
	slices.Sort(keys)
	keys = slices.Compact(keys)
	if slices.Contains(keys, authz.All) {
		return ErrUnknownPermission.WithMessage("只有内置角色可以拥有全部权限")
	}
	if err := tx.Where("role_id = ?", roleID).Delete(&RolePermission{}).Error; err != nil {
		return fmt.Errorf("iam: clear role grants: %w", err)
	}
	if len(keys) == 0 {
		return nil
	}
	var n int64
	if err := tx.Model(&PermissionNode{}).Where("key IN ?", keys).Count(&n).Error; err != nil {
		return fmt.Errorf("iam: check permissions: %w", err)
	}
	if int(n) != len(keys) {
		return ErrUnknownPermission
	}
	grants := make([]RolePermission, 0, len(keys))
	for _, k := range keys {
		grants = append(grants, RolePermission{RoleID: roleID, PermissionKey: k})
	}
	if err := tx.Create(&grants).Error; err != nil {
		return fmt.Errorf("iam: grant permissions: %w", err)
	}
	return nil
}

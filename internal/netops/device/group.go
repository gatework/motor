package device

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"gorm.io/gorm"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/database"
)

// Errors returned by group management.
var (
	ErrGroupCode     = apperr.New(apperr.KindConflict, "device.group_code_taken", "分组编码已存在")
	ErrGroupInUse    = apperr.New(apperr.KindConflict, "device.group_in_use", "分组下还有子分组或设备，不能删除")
	ErrGroupCycle    = apperr.New(apperr.KindInvalid, "device.group_cycle", "上级分组不能是自身或下级分组")
	ErrGroupConflict = apperr.New(apperr.KindConflict, "device.group_version_conflict", "分组已被修改，请刷新后重试")
)

// GroupInput is the editable part of a group.
type GroupInput struct {
	ParentID    *int64 `json:"parentId"`
	Code        string `json:"code" binding:"required,max=100"`
	Name        string `json:"name" binding:"required,max=128"`
	Description string `json:"description" binding:"max=1000"`
	Marker      string `json:"marker" binding:"max=32"`
	Enabled     bool   `json:"enabled"`
	Position    int    `json:"position"`
	Version     int64  `json:"version"`
}

// GroupNode is a group with its device count and children.
type GroupNode struct {
	Group

	DeviceCount int64        `json:"deviceCount"`
	Children    []*GroupNode `json:"children"`
}

// Groups manages device groups.
type Groups struct {
	db *gorm.DB
}

// NewGroups returns the group service.
func NewGroups(db *gorm.DB) *Groups {
	return &Groups{db: db}
}

// Tree returns every group as a forest with direct device counts.
func (s *Groups) Tree(ctx context.Context) ([]*GroupNode, error) {
	db := s.db.WithContext(ctx)
	rows, err := loadGroups(db)
	if err != nil {
		return nil, err
	}
	var counts []struct {
		GroupID int64
		N       int64
	}
	if err := db.Model(&Device{}).Select("group_id, count(*) AS n").Where("group_id IS NOT NULL").
		Group("group_id").Scan(&counts).Error; err != nil {
		return nil, fmt.Errorf("device: count by group: %w", err)
	}
	byGroup := make(map[int64]int64, len(counts))
	for _, c := range counts {
		byGroup[c.GroupID] = c.N
	}
	nodes := make(map[int64]*GroupNode, len(rows))
	for _, g := range rows {
		nodes[g.ID] = &GroupNode{Group: g, DeviceCount: byGroup[g.ID], Children: []*GroupNode{}}
	}
	roots := []*GroupNode{}
	for _, g := range rows {
		n := nodes[g.ID]
		if g.ParentID != nil {
			if p, ok := nodes[*g.ParentID]; ok {
				p.Children = append(p.Children, n)
				continue
			}
		}
		roots = append(roots, n)
	}
	return roots, nil
}

// Create adds a group.
func (s *Groups) Create(ctx context.Context, actor int64, in GroupInput) (Group, error) {
	g := Group{
		ParentID: in.ParentID, Code: in.Code, Name: in.Name, Description: in.Description,
		Marker: in.Marker, Enabled: in.Enabled, Position: in.Position, Version: 1,
		CreatedBy: &actor, UpdatedBy: &actor,
	}
	if err := s.db.WithContext(ctx).Create(&g).Error; err != nil {
		return Group{}, groupWriteError(err)
	}
	return g, nil
}

// Update edits a group, checking its version and that it does not become
// its own ancestor.
func (s *Groups) Update(ctx context.Context, actor, id int64, in GroupInput) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if in.ParentID != nil {
			var cycle bool
			err := tx.Raw(`WITH RECURSIVE up AS (SELECT id, parent_id FROM device_groups WHERE id = ?
				UNION ALL SELECT g.id, g.parent_id FROM device_groups g JOIN up ON g.id = up.parent_id)
				SELECT EXISTS (SELECT 1 FROM up WHERE id = ?)`, *in.ParentID, id).Scan(&cycle).Error
			if err != nil {
				return fmt.Errorf("device: check group cycle: %w", err)
			}
			if cycle {
				return ErrGroupCycle
			}
		}
		res := tx.Model(&Group{}).Where("id = ? AND version = ?", id, in.Version).Updates(map[string]any{
			"parent_id": in.ParentID, "code": in.Code, "name": in.Name, "description": in.Description,
			"marker": in.Marker, "enabled": in.Enabled, "position": in.Position,
			"version": gorm.Expr("version + 1"), "updated_by": actor, "updated_at": time.Now(),
		})
		if res.Error != nil {
			return groupWriteError(res.Error)
		}
		return database.Affected(res, ErrGroupConflict)
	})
}

// Delete removes a group with no children and no devices.
func (s *Groups) Delete(ctx context.Context, id int64) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var children, devices int64
		if err := tx.Model(&Group{}).Where("parent_id = ?", id).Count(&children).Error; err != nil {
			return fmt.Errorf("device: count child groups: %w", err)
		}
		if err := tx.Model(&Device{}).Where("group_id = ?", id).Count(&devices).Error; err != nil {
			return fmt.Errorf("device: count group devices: %w", err)
		}
		if children > 0 || devices > 0 {
			return ErrGroupInUse
		}
		return database.Affected(tx.Delete(&Group{}, id), ErrGroupNotFound)
	})
}

// loadGroups returns every group in the order markers are matched.
func loadGroups(db *gorm.DB) ([]Group, error) {
	var groups []Group
	if err := db.Order("position, name, id").Find(&groups).Error; err != nil {
		return nil, fmt.Errorf("device: load groups: %w", err)
	}
	slices.SortStableFunc(groups, func(a, b Group) int { return cmp.Compare(a.Position, b.Position) })
	return groups, nil
}

func groupWriteError(err error) error {
	switch {
	case database.IsDuplicate(err):
		return ErrGroupCode
	case database.IsForeignKey(err):
		return ErrGroupNotFound.WithMessage("上级分组不存在")
	}
	return fmt.Errorf("device: write group: %w", err)
}

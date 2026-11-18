package iam

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/database"
)

// Errors returned by department management.
var (
	ErrDepartmentNotFound = apperr.New(apperr.KindNotFound, "iam.department_not_found", "部门不存在")
	ErrDepartmentCycle    = apperr.New(apperr.KindInvalid, "iam.department_cycle", "上级部门不能是自身或下级部门")
	ErrDepartmentInUse    = apperr.New(apperr.KindConflict, "iam.department_in_use", "部门下还有子部门或用户，不能删除")
)

// Department is a node of the organisation tree. Path lists the IDs from
// the root down to and including this department, as "/1/4/9/", so a
// subtree is every path with this path as prefix.
type Department struct {
	ID        int64
	ParentID  *int64
	Path      string
	Name      string
	Sort      int
	Leader    string
	Phone     string
	Email     string
	Status    Status
	CreatedBy *int64
	UpdatedBy *int64
	CreatedAt time.Time
	UpdatedAt time.Time
}

// TableName implements gorm's tabler.
func (Department) TableName() string { return "departments" }

// DepartmentInput is the editable part of a department.
type DepartmentInput struct {
	ParentID *int64 `json:"parentId"`
	Name     string `json:"name" binding:"required,max=64"`
	Sort     int    `json:"sort"`
	Leader   string `json:"leader" binding:"max=64"`
	Phone    string `json:"phone" binding:"max=32"`
	Email    string `json:"email" binding:"omitempty,email,max=128"`
	Status   Status `json:"status" binding:"required,oneof=active disabled"`
}

// DepartmentNode is a department with its children.
type DepartmentNode struct {
	ID       int64             `json:"id"`
	ParentID *int64            `json:"parentId"`
	Name     string            `json:"name"`
	Sort     int               `json:"sort"`
	Leader   string            `json:"leader"`
	Phone    string            `json:"phone"`
	Email    string            `json:"email"`
	Status   Status            `json:"status"`
	Children []*DepartmentNode `json:"children"`
}

// Departments manages the organisation tree.
type Departments struct {
	db *gorm.DB
}

// NewDepartments returns the department service.
func NewDepartments(db *gorm.DB) *Departments {
	return &Departments{db: db}
}

// Tree returns every department as a forest ordered by sort and ID.
func (s *Departments) Tree(ctx context.Context) ([]*DepartmentNode, error) {
	var rows []Department
	if err := s.db.WithContext(ctx).Order("sort, id").Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("iam: list departments: %w", err)
	}
	nodes := make(map[int64]*DepartmentNode, len(rows))
	for _, d := range rows {
		nodes[d.ID] = &DepartmentNode{
			ID: d.ID, ParentID: d.ParentID, Name: d.Name, Sort: d.Sort,
			Leader: d.Leader, Phone: d.Phone, Email: d.Email, Status: d.Status,
			Children: []*DepartmentNode{},
		}
	}
	roots := []*DepartmentNode{}
	for _, d := range rows {
		n := nodes[d.ID]
		if d.ParentID != nil {
			if p, ok := nodes[*d.ParentID]; ok {
				p.Children = append(p.Children, n)
				continue
			}
		}
		roots = append(roots, n)
	}
	sortNodes(roots)
	return roots, nil
}

// Create adds a department under its parent.
func (s *Departments) Create(ctx context.Context, actor int64, in DepartmentInput) (Department, error) {
	d := Department{
		ParentID: in.ParentID, Name: in.Name, Sort: in.Sort, Leader: in.Leader,
		Phone: in.Phone, Email: in.Email, Status: in.Status, CreatedBy: &actor, UpdatedBy: &actor,
	}
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		parentPath, err := s.parentPath(tx, in.ParentID)
		if err != nil {
			return err
		}
		if err := tx.Create(&d).Error; err != nil {
			return fmt.Errorf("iam: create department: %w", err)
		}
		d.Path = parentPath + strconv.FormatInt(d.ID, 10) + "/"
		return tx.Model(&d).Update("path", d.Path).Error
	})
	if err != nil {
		return Department{}, err
	}
	return d, nil
}

// Update edits a department. Moving it re-roots its whole subtree.
func (s *Departments) Update(ctx context.Context, actor, id int64, in DepartmentInput) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var cur Department
		if err := tx.Take(&cur, id).Error; err != nil {
			return notFound(err, ErrDepartmentNotFound)
		}
		parentPath, err := s.parentPath(tx, in.ParentID)
		if err != nil {
			return err
		}
		if strings.HasPrefix(parentPath, cur.Path) {
			return ErrDepartmentCycle
		}
		newPath := parentPath + strconv.FormatInt(id, 10) + "/"
		err = tx.Model(&Department{}).Where("id = ?", id).Updates(map[string]any{
			"parent_id": in.ParentID, "name": in.Name, "sort": in.Sort, "leader": in.Leader,
			"phone": in.Phone, "email": in.Email, "status": in.Status,
			"updated_by": actor, "updated_at": time.Now(),
		}).Error
		if err != nil {
			return fmt.Errorf("iam: update department: %w", err)
		}
		if newPath == cur.Path {
			return nil
		}
		err = tx.Model(&Department{}).Where("path LIKE ?", cur.Path+"%").
			Update("path", gorm.Expr("? || substr(path, ?)", newPath, len(cur.Path)+1)).Error
		if err != nil {
			return fmt.Errorf("iam: move department subtree: %w", err)
		}
		return nil
	})
}

// Delete removes a department that has no children and no users.
func (s *Departments) Delete(ctx context.Context, id int64) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var children, users int64
		if err := tx.Model(&Department{}).Where("parent_id = ?", id).Count(&children).Error; err != nil {
			return fmt.Errorf("iam: count child departments: %w", err)
		}
		if err := tx.Model(&User{}).Where("department_id = ?", id).Count(&users).Error; err != nil {
			return fmt.Errorf("iam: count department users: %w", err)
		}
		if children > 0 || users > 0 {
			return ErrDepartmentInUse
		}
		return database.Affected(tx.Delete(&Department{}, id), ErrDepartmentNotFound)
	})
}

// parentPath returns the path of the parent, or "/" for a root.
func (s *Departments) parentPath(tx *gorm.DB, parentID *int64) (string, error) {
	if parentID == nil {
		return "/", nil
	}
	var p Department
	if err := tx.Select("path").Take(&p, *parentID).Error; err != nil {
		return "", notFound(err, ErrDepartmentNotFound.WithMessage("上级部门不存在"))
	}
	return p.Path, nil
}

func sortNodes(nodes []*DepartmentNode) {
	slices.SortFunc(nodes, func(a, b *DepartmentNode) int {
		return cmp.Or(cmp.Compare(a.Sort, b.Sort), cmp.Compare(a.ID, b.ID))
	})
	for _, n := range nodes {
		sortNodes(n.Children)
	}
}

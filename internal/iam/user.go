package iam

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/page"
)

// Errors returned by user management.
var (
	ErrUsernameTaken    = apperr.New(apperr.KindConflict, "iam.username_taken", "用户名已存在")
	ErrUnknownRole      = apperr.New(apperr.KindInvalid, "iam.unknown_role", "角色不存在")
	ErrUnknownReference = apperr.New(apperr.KindInvalid, "iam.unknown_reference", "部门或岗位不存在")
	ErrProtectedUser    = apperr.New(apperr.KindForbidden, "iam.protected_user", "不能删除或停用当前账号和内置管理员")
	ErrWeakPassword     = apperr.New(apperr.KindInvalid, "iam.weak_password", "密码长度需在 6 到 72 个字符之间")
)

// UserView is a user as administrators see it.
type UserView struct {
	ID             int64     `json:"id"`
	Username       string    `json:"username"`
	Name           string    `json:"name"`
	Email          string    `json:"email"`
	Phone          string    `json:"phone"`
	Avatar         string    `json:"avatar"`
	DepartmentID   *int64    `json:"departmentId"`
	DepartmentName string    `json:"departmentName"`
	PostID         *int64    `json:"postId"`
	Status         Status    `json:"status"`
	Remark         string    `json:"remark"`
	RoleIDs        []int64   `json:"roleIds"`
	CreatedAt      time.Time `json:"createdAt"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

// UserFilter selects users for a list.
type UserFilter struct {
	page.Query

	Keyword      string `form:"keyword"`
	Status       Status `form:"status"`
	DepartmentID int64  `form:"departmentId"`
}

// UserInput is the editable part of a user.
type UserInput struct {
	Name         string  `json:"name" binding:"max=64"`
	Email        string  `json:"email" binding:"omitempty,email,max=128"`
	Phone        string  `json:"phone" binding:"max=32"`
	DepartmentID *int64  `json:"departmentId"`
	PostID       *int64  `json:"postId"`
	Status       Status  `json:"status" binding:"required,oneof=active disabled"`
	Remark       string  `json:"remark" binding:"max=500"`
	RoleIDs      []int64 `json:"roleIds" binding:"max=50,dive,gt=0"`
}

// NewUser is the input for creating a user.
type NewUser struct {
	UserInput

	Username string `json:"username" binding:"required,min=2,max=64"`
	Password string `json:"password" binding:"required"`
}

// Users manages operator accounts.
type Users struct {
	db    *gorm.DB
	cache AuthCache
	guard *authz.Guard
}

// NewUsers returns the user service.
func NewUsers(db *gorm.DB, cache AuthCache, guard *authz.Guard) *Users {
	return &Users{db: db, cache: cache, guard: guard}
}

// List returns one page of users, newest first.
func (s *Users) List(ctx context.Context, f UserFilter) (page.Result[UserView], error) {
	q := s.db.WithContext(ctx).Model(&User{})
	if f.Keyword != "" {
		like := database.Like(f.Keyword)
		q = q.Where("username ILIKE ? OR name ILIKE ? OR phone ILIKE ?", like, like, like)
	}
	if f.Status != "" {
		q = q.Where("status = ?", f.Status)
	}
	if f.DepartmentID > 0 {
		q = q.Where("department_id IN (SELECT id FROM departments WHERE path LIKE (SELECT path FROM departments WHERE id = ?) || '%')", f.DepartmentID)
	}
	res, err := database.Paginate[User](q.Order("id DESC"), f.Query)
	if err != nil {
		return page.Result[UserView]{}, fmt.Errorf("iam: list users: %w", err)
	}
	views, err := s.views(ctx, res.List)
	if err != nil {
		return page.Result[UserView]{}, err
	}
	return page.New(views, res.Count, page.Query{PageIndex: res.PageIndex, PageSize: res.PageSize}), nil
}

// Get returns one user.
func (s *Users) Get(ctx context.Context, id int64) (UserView, error) {
	var u User
	if err := s.db.WithContext(ctx).Take(&u, id).Error; err != nil {
		return UserView{}, notFound(err, ErrUserNotFound)
	}
	views, err := s.views(ctx, []User{u})
	if err != nil {
		return UserView{}, err
	}
	return views[0], nil
}

// Create adds a user with the given roles.
func (s *Users) Create(ctx context.Context, actor int64, in NewUser) (UserView, error) {
	hash, err := hashPassword(in.Password)
	if err != nil {
		return UserView{}, err
	}
	u := User{
		Username:     in.Username,
		PasswordHash: hash,
		AuthVersion:  1,
		CreatedBy:    &actor,
		UpdatedBy:    &actor,
	}
	applyUserInput(&u, in.UserInput)
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&u).Error; err != nil {
			return userWriteError(err)
		}
		return replaceRoles(tx, u.ID, in.RoleIDs)
	})
	if err != nil {
		return UserView{}, err
	}
	if err := s.guard.Invalidate(ctx); err != nil {
		return UserView{}, err
	}
	return s.Get(ctx, u.ID)
}

// Update changes a user's profile, status and roles.
func (s *Users) Update(ctx context.Context, actor, id int64, in UserInput) (UserView, error) {
	if in.Status == StatusDisabled && (id == actor || s.isBuiltinAdmin(ctx, id)) {
		return UserView{}, ErrProtectedUser
	}
	canReset, err := s.guard.Allowed(ctx, actor, PermUserReset)
	if err != nil {
		return UserView{}, err
	}
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		q := tx.Model(&User{}).Where("id = ?", id)
		if !canReset {
			var current User
			if err := q.Clauses(clause.Locking{Strength: "UPDATE"}).Select("email").Take(&current).Error; err != nil {
				return notFound(err, ErrUserNotFound)
			}
			if !strings.EqualFold(current.Email, in.Email) {
				return apperr.ErrForbidden.WithMessage("更改账户邮箱需要重置密码权限")
			}
		}
		res := tx.Model(&User{}).Where("id = ?", id).Updates(map[string]any{
			"name":          in.Name,
			"email":         in.Email,
			"phone":         in.Phone,
			"department_id": in.DepartmentID,
			"post_id":       in.PostID,
			"status":        in.Status,
			"remark":        in.Remark,
			"updated_by":    actor,
			"updated_at":    time.Now(),
		})
		if res.Error != nil {
			return userWriteError(res.Error)
		}
		if res.RowsAffected == 0 {
			return ErrUserNotFound
		}
		return replaceRoles(tx, id, in.RoleIDs)
	})
	if err != nil {
		return UserView{}, err
	}
	if err := s.afterAccessChange(ctx, id); err != nil {
		return UserView{}, err
	}
	return s.Get(ctx, id)
}

// SetStatus enables or disables a user.
func (s *Users) SetStatus(ctx context.Context, actor, id int64, status Status) error {
	if status == StatusDisabled && (id == actor || s.isBuiltinAdmin(ctx, id)) {
		return ErrProtectedUser
	}
	res := s.db.WithContext(ctx).Model(&User{}).Where("id = ?", id).
		Updates(map[string]any{"status": status, "updated_by": actor, "updated_at": time.Now()})
	if err := database.Affected(res, ErrUserNotFound); err != nil {
		return err
	}
	return s.cache.forget(ctx, id)
}

// ResetPassword sets a new password and signs the user out everywhere.
func (s *Users) ResetPassword(ctx context.Context, actor, id int64, password string) error {
	hash, err := hashPassword(password)
	if err != nil {
		return err
	}
	res := s.db.WithContext(ctx).Model(&User{}).Where("id = ?", id).Updates(map[string]any{
		"password_hash": hash,
		"auth_version":  gorm.Expr("auth_version + 1"),
		"updated_by":    actor,
		"updated_at":    time.Now(),
	})
	if err := database.Affected(res, ErrUserNotFound); err != nil {
		return err
	}
	return s.cache.forget(ctx, id)
}

// Delete removes users. The caller and the built-in admin cannot be removed.
func (s *Users) Delete(ctx context.Context, actor int64, ids []int64) error {
	for _, id := range ids {
		if id == actor || s.isBuiltinAdmin(ctx, id) {
			return ErrProtectedUser
		}
	}
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("user_id IN ?", ids).Delete(&UserRole{}).Error; err != nil {
			return fmt.Errorf("iam: delete user roles: %w", err)
		}
		if err := tx.Where("id IN ?", ids).Delete(&User{}).Error; err != nil {
			return fmt.Errorf("iam: delete users: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := s.cache.forget(ctx, ids...); err != nil {
		return err
	}
	return s.guard.Invalidate(ctx)
}

func (s *Users) afterAccessChange(ctx context.Context, id int64) error {
	if err := s.cache.forget(ctx, id); err != nil {
		return err
	}
	return s.guard.Invalidate(ctx)
}

func (s *Users) isBuiltinAdmin(ctx context.Context, id int64) bool {
	var n int64
	err := s.db.WithContext(ctx).Model(&User{}).Where("id = ? AND lower(username) = ?", id, AdminUsername).Count(&n).Error
	// A failed check protects the user; the write that follows reports the
	// database problem if it persists.
	return err != nil || n > 0
}

// views attaches role IDs and department names to users.
func (s *Users) views(ctx context.Context, users []User) ([]UserView, error) {
	if len(users) == 0 {
		return []UserView{}, nil
	}
	ids := make([]int64, 0, len(users))
	var deptIDs []int64
	for _, u := range users {
		ids = append(ids, u.ID)
		if u.DepartmentID != nil {
			deptIDs = append(deptIDs, *u.DepartmentID)
		}
	}
	db := s.db.WithContext(ctx)
	var links []UserRole
	if err := db.Where("user_id IN ?", ids).Order("role_id").Find(&links).Error; err != nil {
		return nil, fmt.Errorf("iam: user roles: %w", err)
	}
	roles := make(map[int64][]int64, len(users))
	for _, l := range links {
		roles[l.UserID] = append(roles[l.UserID], l.RoleID)
	}
	names := map[int64]string{}
	if len(deptIDs) > 0 {
		var depts []Department
		if err := db.Select("id", "name").Where("id IN ?", compactIDs(deptIDs)).Find(&depts).Error; err != nil {
			return nil, fmt.Errorf("iam: user departments: %w", err)
		}
		for _, d := range depts {
			names[d.ID] = d.Name
		}
	}
	out := make([]UserView, 0, len(users))
	for _, u := range users {
		v := UserView{
			ID: u.ID, Username: u.Username, Name: u.Name, Email: u.Email, Phone: u.Phone,
			Avatar: u.Avatar, DepartmentID: u.DepartmentID, PostID: u.PostID,
			Status: u.Status, Remark: u.Remark, RoleIDs: roles[u.ID],
			CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt,
		}
		if v.RoleIDs == nil {
			v.RoleIDs = []int64{}
		}
		if u.DepartmentID != nil {
			v.DepartmentName = names[*u.DepartmentID]
		}
		out = append(out, v)
	}
	return out, nil
}

func applyUserInput(u *User, in UserInput) {
	u.Name = in.Name
	u.Email = in.Email
	u.Phone = in.Phone
	u.DepartmentID = in.DepartmentID
	u.PostID = in.PostID
	u.Status = in.Status
	u.Remark = in.Remark
}

// replaceRoles sets the user's roles to exactly roleIDs.
func replaceRoles(tx *gorm.DB, userID int64, roleIDs []int64) error {
	if err := tx.Where("user_id = ?", userID).Delete(&UserRole{}).Error; err != nil {
		return fmt.Errorf("iam: clear user roles: %w", err)
	}
	roleIDs = compactIDs(roleIDs)
	if len(roleIDs) == 0 {
		return nil
	}
	var n int64
	if err := tx.Model(&Role{}).Where("id IN ?", roleIDs).Count(&n).Error; err != nil {
		return fmt.Errorf("iam: check roles: %w", err)
	}
	if int(n) != len(roleIDs) {
		return ErrUnknownRole
	}
	links := make([]UserRole, 0, len(roleIDs))
	for _, r := range roleIDs {
		links = append(links, UserRole{UserID: userID, RoleID: r})
	}
	if err := tx.Create(&links).Error; err != nil {
		return fmt.Errorf("iam: set user roles: %w", err)
	}
	return nil
}

func hashPassword(password string) (string, error) {
	if len(password) < 6 || len(password) > 72 {
		return "", ErrWeakPassword
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", fmt.Errorf("iam: hash password: %w", err)
	}
	return string(hash), nil
}

func userWriteError(err error) error {
	switch {
	case database.IsDuplicate(err):
		return ErrUsernameTaken
	case database.IsForeignKey(err):
		return ErrUnknownReference
	}
	return fmt.Errorf("iam: write user: %w", err)
}

// notFound maps gorm's missing-row error to the domain sentinel.
func notFound(err, missing error) error {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return missing
	}
	return fmt.Errorf("iam: %w", err)
}

// compactIDs returns ids sorted without duplicates.
func compactIDs(ids []int64) []int64 {
	out := slices.Clone(ids)
	slices.Sort(out)
	return slices.Compact(out)
}

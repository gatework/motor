package iam

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/motor/internal/platform/authz"
)

// AdminRoleKey is the built-in role that holds every permission.
const AdminRoleKey = "admin"

// AdminUsername is the account Seed creates on a fresh database.
const AdminUsername = "admin"

// SeedResult reports what Seed changed.
type SeedResult struct {
	Permissions  int
	AdminCreated bool
}

// Seed synchronises the permission tree with catalog, ensures the built-in
// admin role holds "*", and creates the admin user when it does not exist.
// It is idempotent. Permission keys that left the catalogue are deleted,
// together with their grants.
func Seed(ctx context.Context, db *gorm.DB, catalog []authz.Permission, adminPassword string) (SeedResult, error) {
	var res SeedResult
	err := db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		n, err := syncPermissions(tx, catalog)
		if err != nil {
			return err
		}
		res.Permissions = n
		roleID, err := ensureAdminRole(tx)
		if err != nil {
			return err
		}
		created, err := ensureAdminUser(tx, roleID, adminPassword)
		if err != nil {
			return err
		}
		res.AdminCreated = created
		return nil
	})
	if err != nil {
		return SeedResult{}, fmt.Errorf("iam: seed: %w", err)
	}
	return res, nil
}

// RootPermission is the catalogue entry for the grant that allows everything.
func RootPermission() authz.Permission {
	return authz.Permission{Key: authz.All, Name: "全部权限"}
}

func syncPermissions(tx *gorm.DB, catalog []authz.Permission) (int, error) {
	keys := make([]string, 0, len(catalog))
	rows := make([]PermissionNode, 0, len(catalog))
	for _, p := range catalog {
		keys = append(keys, p.Key)
		rows = append(rows, PermissionNode{Key: p.Key, Name: p.Name, Sort: p.Sort})
	}
	if len(rows) == 0 {
		return 0, errors.New("empty permission catalogue")
	}
	// Insert without parents first so that the order of the catalogue does
	// not matter for the foreign key, then link parents.
	err := tx.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "key"}},
		DoUpdates: clause.AssignmentColumns([]string{"name", "sort"}),
	}).Create(&rows).Error
	if err != nil {
		return 0, fmt.Errorf("upsert permissions: %w", err)
	}
	for _, p := range catalog {
		var parent any
		if p.Parent != "" {
			if !slices.Contains(keys, p.Parent) {
				return 0, fmt.Errorf("permission %s: unknown parent %s", p.Key, p.Parent)
			}
			parent = p.Parent
		}
		err := tx.Model(&PermissionNode{}).Where("key = ?", p.Key).Update("parent_key", parent).Error
		if err != nil {
			return 0, fmt.Errorf("link permission %s: %w", p.Key, err)
		}
	}
	if err := tx.Where("key NOT IN ?", keys).Delete(&PermissionNode{}).Error; err != nil {
		return 0, fmt.Errorf("prune permissions: %w", err)
	}
	return len(rows), nil
}

func ensureAdminRole(tx *gorm.DB) (int64, error) {
	role := Role{Key: AdminRoleKey, Name: "超级管理员", Status: StatusActive, Builtin: true}
	err := tx.Where("key = ?", AdminRoleKey).Attrs(role).FirstOrCreate(&role).Error
	if err != nil {
		return 0, fmt.Errorf("ensure admin role: %w", err)
	}
	grant := RolePermission{RoleID: role.ID, PermissionKey: authz.All}
	if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&grant).Error; err != nil {
		return 0, fmt.Errorf("grant admin role: %w", err)
	}
	return role.ID, nil
}

func ensureAdminUser(tx *gorm.DB, roleID int64, password string) (bool, error) {
	var count int64
	if err := tx.Model(&User{}).Where("lower(username) = ?", AdminUsername).Count(&count).Error; err != nil {
		return false, fmt.Errorf("find admin user: %w", err)
	}
	if count > 0 {
		return false, nil
	}
	if len(password) < 6 {
		return false, errors.New("admin password must be at least 6 characters")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return false, fmt.Errorf("hash admin password: %w", err)
	}
	u := User{Username: AdminUsername, PasswordHash: string(hash), Name: "管理员", Status: StatusActive, AuthVersion: 1}
	if err := tx.Create(&u).Error; err != nil {
		return false, fmt.Errorf("create admin user: %w", err)
	}
	if err := tx.Create(&UserRole{UserID: u.ID, RoleID: roleID}).Error; err != nil {
		return false, fmt.Errorf("assign admin role: %w", err)
	}
	return true, nil
}

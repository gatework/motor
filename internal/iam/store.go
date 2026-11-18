package iam

import (
	"context"
	"errors"
	"fmt"

	"gorm.io/gorm"

	"github.com/gatework/motor/internal/platform/authz"
)

// Store reads and writes iam tables.
type Store struct {
	db *gorm.DB
}

// NewStore returns a store over db.
func NewStore(db *gorm.DB) *Store {
	return &Store{db: db}
}

// UserByUsername finds a user that is not deleted by name, ignoring case.
func (s *Store) UserByUsername(ctx context.Context, username string) (User, error) {
	var u User
	err := s.db.WithContext(ctx).Where("lower(username) = lower(?)", username).Take(&u).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return User{}, ErrUserNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("iam: user by username: %w", err)
	}
	return u, nil
}

// User finds a user by ID.
func (s *Store) User(ctx context.Context, id int64) (User, error) {
	var u User
	err := s.db.WithContext(ctx).Take(&u, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return User{}, ErrUserNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("iam: user %d: %w", id, err)
	}
	return u, nil
}

// AuthState returns the user's auth version and status.
func (s *Store) AuthState(ctx context.Context, id int64) (int64, Status, error) {
	var row struct {
		AuthVersion int64
		Status      Status
	}
	err := s.db.WithContext(ctx).Model(&User{}).Select("auth_version", "status").Where("id = ?", id).Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return 0, "", ErrUserNotFound
	}
	if err != nil {
		return 0, "", fmt.Errorf("iam: auth state %d: %w", id, err)
	}
	return row.AuthVersion, row.Status, nil
}

// BumpAuthVersion revokes every token issued to the user.
func (s *Store) BumpAuthVersion(ctx context.Context, id int64) error {
	res := s.db.WithContext(ctx).Model(&User{}).Where("id = ?", id).
		Update("auth_version", gorm.Expr("auth_version + 1"))
	if res.Error != nil {
		return fmt.Errorf("iam: bump auth version %d: %w", id, res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrUserNotFound
	}
	return nil
}

// RoleKeys returns the keys of the user's active roles.
func (s *Store) RoleKeys(ctx context.Context, userID int64) ([]string, error) {
	var keys []string
	err := s.db.WithContext(ctx).Model(&Role{}).
		Joins("JOIN user_roles ur ON ur.role_id = roles.id").
		Where("ur.user_id = ? AND roles.status = ?", userID, StatusActive).
		Order("roles.sort, roles.id").
		Pluck("roles.key", &keys).Error
	if err != nil {
		return nil, fmt.Errorf("iam: role keys %d: %w", userID, err)
	}
	return keys, nil
}

// Policy implements authz.PolicySource. Disabled or deleted roles grant
// nothing; disabled users are rejected earlier by authentication.
func (s *Store) Policy(ctx context.Context) (authz.Policy, error) {
	db := s.db.WithContext(ctx)
	var p authz.Policy
	err := db.Table("role_permissions rp").
		Select("rp.role_id, rp.permission_key AS key").
		Joins("JOIN roles r ON r.id = rp.role_id AND r.deleted_at IS NULL AND r.status = ?", StatusActive).
		Scan(&p.Grants).Error
	if err != nil {
		return authz.Policy{}, fmt.Errorf("iam: load grants: %w", err)
	}
	err = db.Table("user_roles ur").
		Select("ur.user_id, ur.role_id").
		Joins("JOIN users u ON u.id = ur.user_id AND u.deleted_at IS NULL").
		Scan(&p.Memberships).Error
	if err != nil {
		return authz.Policy{}, fmt.Errorf("iam: load memberships: %w", err)
	}
	return p, nil
}

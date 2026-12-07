package iam

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/database"
)

// Profile is the signed-in user's own account page.
type Profile struct {
	ID             int64     `json:"id"`
	Username       string    `json:"username"`
	Name           string    `json:"name"`
	Email          string    `json:"email"`
	Phone          string    `json:"phone"`
	Avatar         string    `json:"avatar"`
	DepartmentName string    `json:"departmentName"`
	PostName       string    `json:"postName"`
	Roles          []string  `json:"roles"`
	CreatedAt      time.Time `json:"createdAt"`
}

// ProfileInput is what users may change about themselves.
type ProfileInput struct {
	CurrentPassword string `json:"currentPassword" binding:"max=128"`
	Name            string `json:"name" binding:"max=64"`
	Email           string `json:"email" binding:"omitempty,email,max=128"`
	Phone           string `json:"phone" binding:"max=32"`
}

// AvatarStore saves an uploaded avatar and returns its URL.
type AvatarStore interface {
	Save(ctx context.Context, category, ext string, allowed []string, r io.Reader) (string, error)
}

// Profiles lets users manage their own account.
type Profiles struct {
	db      *gorm.DB
	cache   AuthCache
	issuer  *auth.Issuer
	avatars AvatarStore
}

// NewProfiles returns the profile service.
func NewProfiles(db *gorm.DB, cache AuthCache, issuer *auth.Issuer, avatars AvatarStore) *Profiles {
	return &Profiles{db: db, cache: cache, issuer: issuer, avatars: avatars}
}

// Get returns the user's profile.
func (s *Profiles) Get(ctx context.Context, userID int64) (Profile, error) {
	var p Profile
	err := s.db.WithContext(ctx).Table("users u").
		Select("u.id, u.username, u.name, u.email, u.phone, u.avatar, u.created_at, "+
			"COALESCE(d.name, '') AS department_name, COALESCE(p.name, '') AS post_name").
		Joins("LEFT JOIN departments d ON d.id = u.department_id").
		Joins("LEFT JOIN posts p ON p.id = u.post_id").
		Where("u.id = ? AND u.deleted_at IS NULL", userID).
		Take(&p).Error
	if err != nil {
		return Profile{}, notFound(err, ErrUserNotFound)
	}
	err = s.db.WithContext(ctx).Model(&Role{}).
		Joins("JOIN user_roles ur ON ur.role_id = roles.id").
		Where("ur.user_id = ?", userID).Order("roles.sort, roles.id").
		Pluck("roles.name", &p.Roles).Error
	if err != nil {
		return Profile{}, fmt.Errorf("iam: profile roles: %w", err)
	}
	if p.Roles == nil {
		p.Roles = []string{}
	}
	return p, nil
}

// Update changes the user's own contact details.
func (s *Profiles) Update(ctx context.Context, userID int64, in ProfileInput) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var account User
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("id", "email", "password_hash").Take(&account, userID).Error; err != nil {
			return notFound(err, ErrUserNotFound)
		}
		if !strings.EqualFold(account.Email, in.Email) && bcrypt.CompareHashAndPassword([]byte(account.PasswordHash), []byte(in.CurrentPassword)) != nil {
			return ErrPassword
		}
		return database.Affected(tx.Model(&account).Updates(map[string]any{
			"name": in.Name, "email": in.Email, "phone": in.Phone, "updated_by": userID, "updated_at": time.Now(),
		}), ErrUserNotFound)
	})
}

// ChangePassword checks the old password, sets the new one, revokes every
// other session and returns a fresh token for this one.
func (s *Profiles) ChangePassword(ctx context.Context, userID int64, oldPassword, newPassword string) (auth.Token, error) {
	hash, err := hashPassword(newPassword)
	if err != nil {
		return auth.Token{}, err
	}
	var version int64
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var u User
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("password_hash").Take(&u, userID).Error; err != nil {
			return notFound(err, ErrUserNotFound)
		}
		if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(oldPassword)) != nil {
			return ErrPassword
		}
		return tx.Raw(
			"UPDATE users SET password_hash = ?, auth_version = auth_version + 1, updated_at = now() WHERE id = ? RETURNING auth_version",
			hash, userID,
		).Scan(&version).Error
	})
	if err != nil {
		return auth.Token{}, err
	}
	if err := s.cache.forget(ctx, userID); err != nil {
		return auth.Token{}, err
	}
	return s.issuer.Issue(userID, version)
}

// SetAvatar stores an uploaded image and makes it the user's avatar.
func (s *Profiles) SetAvatar(ctx context.Context, userID int64, ext string, r io.Reader) (string, error) {
	url, err := s.avatars.Save(ctx, "avatar", ext, []string{".png", ".jpg", ".jpeg", ".webp", ".gif"}, r)
	if err != nil {
		return "", fmt.Errorf("iam: save avatar: %w", err)
	}
	res := s.db.WithContext(ctx).Model(&User{}).Where("id = ?", userID).
		Updates(map[string]any{"avatar": url, "updated_at": time.Now()})
	if err := database.Affected(res, ErrUserNotFound); err != nil {
		return "", err
	}
	return url, nil
}

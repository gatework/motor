package iam

import (
	"context"
	"fmt"
	"time"

	"gorm.io/gorm"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/page"
)

// Errors returned by post management.
var (
	ErrPostNotFound = apperr.New(apperr.KindNotFound, "iam.post_not_found", "岗位不存在")
	ErrPostCodeUsed = apperr.New(apperr.KindConflict, "iam.post_code_taken", "岗位编码已存在")
)

// Post is a job title users can hold.
type Post struct {
	ID        int64     `json:"id"`
	Code      string    `json:"code"`
	Name      string    `json:"name"`
	Sort      int       `json:"sort"`
	Status    Status    `json:"status"`
	Remark    string    `json:"remark"`
	CreatedBy *int64    `json:"-"`
	UpdatedBy *int64    `json:"-"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// TableName implements gorm's tabler.
func (Post) TableName() string { return "posts" }

// PostInput is the editable part of a post.
type PostInput struct {
	Code   string `json:"code" binding:"required,max=64"`
	Name   string `json:"name" binding:"required,max=64"`
	Sort   int    `json:"sort"`
	Status Status `json:"status" binding:"required,oneof=active disabled"`
	Remark string `json:"remark" binding:"max=500"`
}

// PostFilter selects posts for a list.
type PostFilter struct {
	page.Query

	Keyword string `form:"keyword"`
	Status  Status `form:"status"`
}

// Posts manages job titles.
type Posts struct {
	db *gorm.DB
}

// NewPosts returns the post service.
func NewPosts(db *gorm.DB) *Posts {
	return &Posts{db: db}
}

// List returns one page of posts ordered by sort.
func (s *Posts) List(ctx context.Context, f PostFilter) (page.Result[Post], error) {
	q := s.db.WithContext(ctx).Model(&Post{})
	if f.Keyword != "" {
		like := database.Like(f.Keyword)
		q = q.Where("code ILIKE ? OR name ILIKE ?", like, like)
	}
	if f.Status != "" {
		q = q.Where("status = ?", f.Status)
	}
	res, err := database.Paginate[Post](q.Order("sort, id"), f.Query)
	if err != nil {
		return page.Result[Post]{}, fmt.Errorf("iam: list posts: %w", err)
	}
	return res, nil
}

// Create adds a post.
func (s *Posts) Create(ctx context.Context, actor int64, in PostInput) (Post, error) {
	p := Post{Code: in.Code, Name: in.Name, Sort: in.Sort, Status: in.Status, Remark: in.Remark, CreatedBy: &actor, UpdatedBy: &actor}
	if err := s.db.WithContext(ctx).Create(&p).Error; err != nil {
		return Post{}, postWriteError(err)
	}
	return p, nil
}

// Update edits a post.
func (s *Posts) Update(ctx context.Context, actor, id int64, in PostInput) error {
	res := s.db.WithContext(ctx).Model(&Post{}).Where("id = ?", id).Updates(map[string]any{
		"code": in.Code, "name": in.Name, "sort": in.Sort, "status": in.Status, "remark": in.Remark,
		"updated_by": actor, "updated_at": time.Now(),
	})
	if res.Error != nil {
		return postWriteError(res.Error)
	}
	return database.Affected(res, ErrPostNotFound)
}

// Delete removes posts; users holding them keep no post.
func (s *Posts) Delete(ctx context.Context, ids []int64) error {
	if err := s.db.WithContext(ctx).Where("id IN ?", ids).Delete(&Post{}).Error; err != nil {
		return fmt.Errorf("iam: delete posts: %w", err)
	}
	return nil
}

func postWriteError(err error) error {
	if database.IsDuplicate(err) {
		return ErrPostCodeUsed
	}
	return fmt.Errorf("iam: write post: %w", err)
}

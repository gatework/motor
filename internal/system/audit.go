package system

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"github.com/gatework/motor/internal/platform/audit"
	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/httpx"
	"github.com/gatework/motor/internal/platform/page"
)

// LoginLog is a stored sign-in attempt.
type LoginLog struct {
	ID        int64     `json:"id"`
	Username  string    `json:"username"`
	UserID    *int64    `json:"userId"`
	Success   bool      `json:"success"`
	Reason    string    `json:"reason"`
	ClientIP  string    `json:"clientIp"`
	UserAgent string    `json:"userAgent"`
	CreatedAt time.Time `json:"createdAt"`
}

// TableName implements gorm's tabler.
func (LoginLog) TableName() string { return "login_logs" }

// OperationLog is a stored state-changing API call. Request bodies are not
// stored: they may carry passwords, device credentials or configuration.
type OperationLog struct {
	ID         int64     `json:"id"`
	UserID     *int64    `json:"userId"`
	Username   string    `json:"username"`
	Method     string    `json:"method"`
	Route      string    `json:"route"`
	Path       string    `json:"path"`
	Status     int       `json:"status"`
	DurationMS int       `json:"durationMs"`
	ClientIP   string    `json:"clientIp"`
	RequestID  string    `json:"requestId"`
	CreatedAt  time.Time `json:"createdAt"`
}

// TableName implements gorm's tabler.
func (OperationLog) TableName() string { return "operation_logs" }

// AuditFilter selects audit entries.
type AuditFilter struct {
	page.Query

	Username string    `form:"username"`
	ClientIP string    `form:"clientIp"`
	From     time.Time `form:"from" time_format:"2006-01-02T15:04:05Z07:00"`
	To       time.Time `form:"to" time_format:"2006-01-02T15:04:05Z07:00"`
}

// Audit stores and lists the audit trail.
type Audit struct {
	db  *gorm.DB
	log *slog.Logger
}

// NewAudit returns the audit service.
func NewAudit(db *gorm.DB, log *slog.Logger) *Audit {
	return &Audit{db: db, log: log}
}

// RecordLogin implements iam.LoginRecorder.
func (s *Audit) RecordLogin(ctx context.Context, e audit.Login) error {
	row := LoginLog{
		Username: e.Username, UserID: e.UserID, Success: e.Success, Reason: e.Reason,
		ClientIP: e.ClientIP, UserAgent: truncate(e.UserAgent, 512), CreatedAt: e.At,
	}
	// A login must not depend on the caller's cancellation for its audit row.
	if err := s.db.WithContext(context.WithoutCancel(ctx)).Create(&row).Error; err != nil {
		return fmt.Errorf("system: record login: %w", err)
	}
	return nil
}

// RecordOperation stores one API call.
func (s *Audit) RecordOperation(ctx context.Context, e audit.Operation) error {
	row := OperationLog{
		UserID: e.UserID, Method: e.Method, Route: e.Route, Path: truncate(e.Path, 512),
		Status: e.Status, DurationMS: int(e.Duration.Milliseconds()), ClientIP: e.ClientIP,
		RequestID: e.RequestID, CreatedAt: e.At,
	}
	if e.UserID != nil {
		row.Username = s.username(ctx, *e.UserID)
	}
	if err := s.db.WithContext(context.WithoutCancel(ctx)).Create(&row).Error; err != nil {
		return fmt.Errorf("system: record operation: %w", err)
	}
	return nil
}

// Middleware records every authenticated request that changes state. It
// runs after the handler so the status is known; a failure to record is
// logged, never shown to the caller whose change already happened.
func (s *Audit) Middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.Method == http.MethodGet || c.Request.Method == http.MethodHead || c.Request.Method == http.MethodOptions {
			c.Next()
			return
		}
		start := time.Now()
		c.Next()
		var uid *int64
		if p, ok := auth.Current(c); ok {
			uid = &p.UserID
		}
		err := s.RecordOperation(c.Request.Context(), audit.Operation{
			UserID: uid, Method: c.Request.Method, Route: c.FullPath(), Path: c.Request.URL.Path,
			Status: c.Writer.Status(), Duration: time.Since(start), ClientIP: c.ClientIP(),
			RequestID: httpx.RequestID(c), At: start,
		})
		if err != nil {
			httpx.Logger(c).ErrorContext(c.Request.Context(), "audit record failed", slog.Any("error", err))
		}
	}
}

// Logins returns one page of sign-in attempts, newest first.
func (s *Audit) Logins(ctx context.Context, f AuditFilter) (page.Result[LoginLog], error) {
	q := filterAudit(s.db.WithContext(ctx).Model(&LoginLog{}), f)
	res, err := database.Paginate[LoginLog](q.Order("id DESC"), f.Query)
	if err != nil {
		return page.Result[LoginLog]{}, fmt.Errorf("system: list logins: %w", err)
	}
	return res, nil
}

// Operations returns one page of operations, newest first.
func (s *Audit) Operations(ctx context.Context, f AuditFilter) (page.Result[OperationLog], error) {
	q := filterAudit(s.db.WithContext(ctx).Model(&OperationLog{}), f)
	res, err := database.Paginate[OperationLog](q.Order("id DESC"), f.Query)
	if err != nil {
		return page.Result[OperationLog]{}, fmt.Errorf("system: list operations: %w", err)
	}
	return res, nil
}

// Prune deletes audit entries older than before and reports how many.
func (s *Audit) Prune(ctx context.Context, before time.Time) (int64, error) {
	var total int64
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		for _, model := range []any{&LoginLog{}, &OperationLog{}} {
			res := tx.Where("created_at < ?", before).Delete(model)
			if res.Error != nil {
				return fmt.Errorf("system: prune audit: %w", res.Error)
			}
			total += res.RowsAffected
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return total, nil
}

func (s *Audit) username(ctx context.Context, userID int64) string {
	var name string
	// The username is a convenience copy; a lookup failure leaves it empty
	// and the user ID still identifies the actor.
	_ = s.db.WithContext(ctx).Table("users").Select("username").Where("id = ?", userID).Scan(&name).Error
	return name
}

func filterAudit(q *gorm.DB, f AuditFilter) *gorm.DB {
	if f.Username != "" {
		q = q.Where("username ILIKE ?", database.Like(f.Username))
	}
	if f.ClientIP != "" {
		q = q.Where("client_ip = ?", f.ClientIP)
	}
	if !f.From.IsZero() {
		q = q.Where("created_at >= ?", f.From)
	}
	if !f.To.IsZero() {
		q = q.Where("created_at < ?", f.To)
	}
	return q
}

// truncate shortens s to at most n bytes without splitting a character.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

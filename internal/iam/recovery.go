package iam

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-redis/redis_rate/v10"
	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/task"
)

const recoveryTask = "iam:password_recovery"
const recoveryTTL = 15 * time.Minute

// ErrRecoveryLink covers malformed, expired, redeemed and superseded links.
var ErrRecoveryLink = apperr.New(apperr.KindInvalid, "iam.recovery_link_invalid", "重置链接已失效，请重新申请")

// RecoveryRequest stores the bound account and the digest of a single-use link.
type RecoveryRequest struct {
	AccountUpdatedAt *time.Time
	ID               string
	UserID           *int64
	Email            string
	AuthVersion      int64
	TokenDigest      []byte
	ExpiresAt        time.Time
	SentAt           *time.Time
}

// TableName implements gorm's tabler.
func (RecoveryRequest) TableName() string { return "password_recovery_requests" }

// RecoveryMailer delivers the opaque link only to its bound mailbox.
type RecoveryMailer interface {
	Send(ctx context.Context, recipient, link string) error
}

// Recovery manages publicly requested password resets and their delivery.
type Recovery struct {
	db         *gorm.DB
	limiter    *redis_rate.Limiter
	cache      AuthCache
	tasks      *asynq.Client
	mailer     RecoveryMailer
	origin     string
	signingKey []byte
}

// NewRecovery uses a purpose-separated keyed token to allow delivery retries
// without persisting a redeemable credential in PostgreSQL or Redis.
func NewRecovery(db *gorm.DB, rdb *redis.Client, tasks *asynq.Client, mailer RecoveryMailer, origin, secret string) *Recovery {
	return &Recovery{db: db, limiter: redis_rate.NewLimiter(rdb), cache: NewAuthCache(rdb), tasks: tasks, mailer: mailer, origin: strings.TrimRight(origin, "/"), signingKey: []byte(secret)}
}

// Request queues identical work for each valid address. Unknown, disabled and
// shared addresses receive the same public response as eligible users.
func (s *Recovery) Request(ctx context.Context, email, ip string) error {
	if s.origin == "" {
		return apperr.ErrUnavailable.WithMessage("邮件找回尚未启用，请联系组织管理员")
	}
	if err := s.limitIP(ctx, ip); err != nil {
		return err
	}
	email = strings.ToLower(strings.TrimSpace(email))
	addrHash := sha256.Sum256([]byte(email))
	limit, err := s.limiter.Allow(ctx, "iam:recovery:mail:"+hex.EncodeToString(addrHash[:]), redis_rate.PerMinute(1))
	if err != nil {
		return fmt.Errorf("iam: rate limit recovery address: %w", err)
	}
	if limit.Allowed == 0 {
		return nil
	}
	db := s.db.WithContext(ctx)
	if err := db.Where("expires_at <= CURRENT_TIMESTAMP").Delete(&RecoveryRequest{}).Error; err != nil {
		return fmt.Errorf("iam: expire recovery requests: %w", err)
	}
	var users []User
	if err := db.Select("id", "email", "status", "auth_version", "updated_at").Where("lower(email) = ? AND email <> ''", email).Limit(2).Find(&users).Error; err != nil {
		return fmt.Errorf("iam: bind recovery account: %w", err)
	}
	id := uuid.NewString()
	digest := sha256.Sum256([]byte(s.token(id)))
	r := RecoveryRequest{ID: id, TokenDigest: digest[:], ExpiresAt: time.Now().Add(recoveryTTL)}
	if len(users) == 1 && users[0].Status == StatusActive {
		r.UserID = &users[0].ID
		r.Email = users[0].Email
		r.AuthVersion = users[0].AuthVersion
		r.AccountUpdatedAt = &users[0].UpdatedAt
	}
	if err := db.Create(&r).Error; err != nil {
		return fmt.Errorf("iam: create recovery request: %w", err)
	}
	_, err = s.tasks.EnqueueContext(ctx, asynq.NewTask(recoveryTask, []byte(r.ID)), asynq.Queue(task.QueueDefault), asynq.TaskID(r.ID), asynq.MaxRetry(3), asynq.Deadline(r.ExpiresAt))
	if err != nil {
		return fmt.Errorf("iam: queue recovery delivery: %w", err)
	}
	return nil
}

// Register attaches the mail job to the worker.
func (s *Recovery) Register(mux *asynq.ServeMux) {
	mux.HandleFunc(recoveryTask, func(ctx context.Context, t *asynq.Task) error {
		return s.Deliver(ctx, string(t.Payload()))
	})
}

// Deliver sends the same token on transport retries. A stale request is ignored.
func (s *Recovery) Deliver(ctx context.Context, id string) error {
	if s.origin == "" {
		return apperr.ErrUnavailable
	}
	if _, err := uuid.Parse(id); err != nil {
		return fmt.Errorf("iam: invalid recovery task: %w", asynq.SkipRetry)
	}
	var r RecoveryRequest
	db := s.db.WithContext(ctx)
	err := db.Where("id = ? AND user_id IS NOT NULL AND sent_at IS NULL AND expires_at > CURRENT_TIMESTAMP", id).Take(&r).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("iam: read recovery request: %w", err)
	}
	var matched int64
	if err = s.boundAccount(db, r).Count(&matched).Error; err != nil {
		return fmt.Errorf("iam: confirm recovery recipient: %w", err)
	}
	if matched == 0 {
		return nil
	}
	if err = s.mailer.Send(ctx, r.Email, s.origin+"/user/reset-password#token="+s.token(id)); err != nil {
		return fmt.Errorf("iam: send recovery mail: %w", err)
	}
	// The recipient may have redeemed the link while the relay acknowledged it.
	if err := db.Model(&r).Where("sent_at IS NULL").Update("sent_at", time.Now()).Error; err != nil {
		return fmt.Errorf("iam: mark recovery mail accepted: %w", err)
	}
	return nil
}

// Validate checks eligibility when a recipient opens the reset form. Reset
// checks the same account binding again while consuming the grant.
func (s *Recovery) Validate(ctx context.Context, token, ip string) error {
	if s.origin == "" {
		return ErrRecoveryLink
	}
	if err := s.limitIP(ctx, ip); err != nil {
		return err
	}
	db := s.db.WithContext(ctx)
	r, err := recoveryByToken(db, token)
	if err != nil {
		return err
	}
	var matched int64
	if err := s.boundAccount(db, r).Count(&matched).Error; err != nil {
		return fmt.Errorf("iam: validate recovery account: %w", err)
	}
	if matched == 0 {
		return ErrRecoveryLink
	}
	return nil
}

func recoveryByToken(db *gorm.DB, token string) (RecoveryRequest, error) {
	var r RecoveryRequest
	if raw, err := base64.RawURLEncoding.DecodeString(token); err != nil || len(raw) != sha256.Size {
		return r, ErrRecoveryLink
	}
	digest := sha256.Sum256([]byte(token))
	err := db.Where("token_digest = ? AND user_id IS NOT NULL AND expires_at > CURRENT_TIMESTAMP", digest[:]).Take(&r).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return r, ErrRecoveryLink
	}
	if err != nil {
		return r, fmt.Errorf("iam: read recovery token: %w", err)
	}
	return r, nil
}

// Reset atomically consumes the link and revokes previously issued sessions.
func (s *Recovery) Reset(ctx context.Context, token, password, ip string) error {
	if s.origin == "" {
		return ErrRecoveryLink
	}
	if err := s.limitIP(ctx, ip); err != nil {
		return err
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		r, err := recoveryByToken(tx.Clauses(clause.Locking{Strength: "UPDATE"}), token)
		if err != nil {
			return err
		}
		hash, err := hashPassword(password)
		if err != nil {
			return err
		}
		userID := *r.UserID
		res := s.boundAccount(tx, r).Updates(map[string]any{"password_hash": hash, "auth_version": gorm.Expr("auth_version + 1"), "updated_by": userID, "updated_at": time.Now()})
		if err := database.Affected(res, ErrRecoveryLink); err != nil {
			return err
		}
		if err := database.Affected(tx.Delete(&r), ErrRecoveryLink); err != nil {
			return err
		}
		return s.cache.revokeBefore(ctx, userID, r.AuthVersion+1)
	})
}

func (s *Recovery) token(id string) string {
	h := hmac.New(sha256.New, s.signingKey)
	h.Write([]byte("motor/password-recovery/v1\x00" + id))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

func (s *Recovery) limitIP(ctx context.Context, ip string) error {
	res, err := s.limiter.Allow(ctx, "iam:recovery:ip:"+ip, redis_rate.PerMinute(12))
	if err != nil {
		return fmt.Errorf("iam: rate limit recovery: %w", err)
	}
	if res.Allowed == 0 {
		return apperr.ErrTooManyRequests
	}
	return nil
}

func (s *Recovery) boundAccount(db *gorm.DB, r RecoveryRequest) *gorm.DB {
	return db.Model(&User{}).Where("id = ? AND status = ? AND lower(email) = lower(?) AND auth_version = ? AND updated_at = ?", r.UserID, StatusActive, r.Email, r.AuthVersion, r.AccountUpdatedAt).
		Where("NOT EXISTS (SELECT 1 FROM users other WHERE other.id <> users.id AND other.deleted_at IS NULL AND lower(other.email) = lower(users.email))")
}

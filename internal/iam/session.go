package iam

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/go-redis/redis_rate/v10"
	"github.com/redis/go-redis/v9"
	"golang.org/x/crypto/bcrypt"

	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
)

const authStateTTL = 5 * time.Minute

// LoginInput is a password login attempt.
type LoginInput struct {
	Username  string
	Password  string
	CaptchaID string
	Captcha   string
	ClientIP  string
}

// Me is the signed-in user as the frontend sees it.
type Me struct {
	UserID       int64    `json:"userId"`
	Username     string   `json:"username"`
	Name         string   `json:"name"`
	Avatar       string   `json:"avatar"`
	DepartmentID *int64   `json:"departmentId"`
	Roles        []string `json:"roles"`
	Permissions  []string `json:"permissions"`
}

// LoginLimit bounds login attempts per username and per client address.
type LoginLimit struct {
	Attempts int
	Window   time.Duration
}

// Sessions signs users in and out and answers who the caller is.
type Sessions struct {
	store    *Store
	issuer   *auth.Issuer
	captchas *Captchas
	guard    *authz.Guard
	rdb      redis.Cmdable
	limiter  *redis_rate.Limiter
	limit    redis_rate.Limit
}

// NewSessions returns the session service.
func NewSessions(store *Store, issuer *auth.Issuer, captchas *Captchas, guard *authz.Guard, rdb *redis.Client, limit LoginLimit) *Sessions {
	return &Sessions{
		store:    store,
		issuer:   issuer,
		captchas: captchas,
		guard:    guard,
		rdb:      rdb,
		limiter:  redis_rate.NewLimiter(rdb),
		limit:    redis_rate.Limit{Rate: limit.Attempts, Burst: limit.Attempts, Period: limit.Window},
	}
}

// Login checks the captcha and password and issues a token.
func (s *Sessions) Login(ctx context.Context, in LoginInput) (auth.Token, error) {
	if err := s.throttle(ctx, "user:"+in.Username, "ip:"+in.ClientIP); err != nil {
		return auth.Token{}, err
	}
	if err := s.captchas.Verify(ctx, in.CaptchaID, in.Captcha); err != nil {
		return auth.Token{}, err
	}
	u, err := s.store.UserByUsername(ctx, in.Username)
	if errors.Is(err, ErrUserNotFound) {
		// Spend the same time as a real comparison so response timing does
		// not reveal which usernames exist.
		_ = bcrypt.CompareHashAndPassword([]byte(dummyHash), []byte(in.Password))
		return auth.Token{}, ErrBadCredentials
	}
	if err != nil {
		return auth.Token{}, err
	}
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(in.Password)) != nil {
		return auth.Token{}, ErrBadCredentials
	}
	if u.Status != StatusActive {
		return auth.Token{}, ErrUserDisabled
	}
	return s.issuer.Issue(u.ID, u.AuthVersion)
}

// Logout revokes every token of the user.
func (s *Sessions) Logout(ctx context.Context, userID int64) error {
	if err := s.store.BumpAuthVersion(ctx, userID); err != nil {
		return err
	}
	return s.forget(ctx, userID)
}

// Refresh issues a new token at the user's current version. The caller has
// already been authenticated, so the version is current.
func (s *Sessions) Refresh(ctx context.Context, userID int64) (auth.Token, error) {
	version, _, err := s.store.AuthState(ctx, userID)
	if err != nil {
		return auth.Token{}, err
	}
	return s.issuer.Issue(userID, version)
}

// Me returns the signed-in user with roles and permission keys.
func (s *Sessions) Me(ctx context.Context, userID int64) (Me, error) {
	u, err := s.store.User(ctx, userID)
	if err != nil {
		return Me{}, err
	}
	roles, err := s.store.RoleKeys(ctx, userID)
	if err != nil {
		return Me{}, err
	}
	perms, err := s.guard.Permissions(ctx, userID)
	if err != nil {
		return Me{}, err
	}
	return Me{
		UserID:       u.ID,
		Username:     u.Username,
		Name:         u.Name,
		Avatar:       u.Avatar,
		DepartmentID: u.DepartmentID,
		Roles:        roles,
		Permissions:  perms,
	}, nil
}

// AuthVersion implements auth.VersionSource with a short Redis cache.
func (s *Sessions) AuthVersion(ctx context.Context, userID int64) (int64, bool, error) {
	key := authStateKey(userID)
	vals, err := s.rdb.HMGet(ctx, key, "version", "active").Result()
	if err == nil && vals[0] != nil && vals[1] != nil {
		v, verr := strconv.ParseInt(fmt.Sprint(vals[0]), 10, 64)
		if verr == nil {
			return v, fmt.Sprint(vals[1]) == "1", nil
		}
	}
	version, status, err := s.store.AuthState(ctx, userID)
	if err != nil {
		return 0, false, err
	}
	active := status == StatusActive
	pipe := s.rdb.TxPipeline()
	pipe.HSet(ctx, key, "version", version, "active", boolDigit(active))
	pipe.Expire(ctx, key, authStateTTL)
	if _, err := pipe.Exec(ctx); err != nil {
		return 0, false, fmt.Errorf("iam: cache auth state: %w", err)
	}
	return version, active, nil
}

// forget drops the cached auth state so the next request reads the database.
func (s *Sessions) forget(ctx context.Context, userID int64) error {
	if err := s.rdb.Del(ctx, authStateKey(userID)).Err(); err != nil {
		return fmt.Errorf("iam: drop auth state: %w", err)
	}
	return nil
}

func (s *Sessions) throttle(ctx context.Context, keys ...string) error {
	for _, k := range keys {
		res, err := s.limiter.Allow(ctx, "iam:login:"+k, s.limit)
		if err != nil {
			return fmt.Errorf("iam: login throttle: %w", err)
		}
		if res.Allowed == 0 {
			return ErrLoginThrottled
		}
	}
	return nil
}

func authStateKey(userID int64) string { return "iam:auth:" + strconv.FormatInt(userID, 10) }

func boolDigit(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// dummyHash is a bcrypt hash of a discarded random secret, compared against
// when the username does not exist.
const dummyHash = "$2a$10$7qB8ctm6OrrcsR95xTH69uxjkyKT7w/04QVi78tcekRpJx68RRQNC"

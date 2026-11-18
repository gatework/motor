package iam

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/go-redis/redis_rate/v10"
	"github.com/redis/go-redis/v9"
	"golang.org/x/crypto/bcrypt"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/audit"
	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
)

// LoginInput is a password login attempt.
type LoginInput struct {
	Username  string
	Password  string
	CaptchaID string
	Captcha   string
	ClientIP  string
	UserAgent string
}

// LoginRecorder stores sign-in attempts for the audit trail.
type LoginRecorder interface {
	RecordLogin(ctx context.Context, e audit.Login) error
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

// LoginResult is either a token or a second-factor challenge.
type LoginResult struct {
	*auth.Token

	MFARequired bool   `json:"mfaRequired,omitempty"`
	Challenge   string `json:"challengeToken,omitempty"`
	ExpiresIn   int    `json:"expiresIn,omitempty"`
}

// MFAInput completes a sign-in that needs a second factor.
type MFAInput struct {
	Challenge    string
	Code         string
	RecoveryCode string
	ClientIP     string
}

const challengeTTL = 5 * time.Minute

// Sessions signs users in and out and answers who the caller is.
type Sessions struct {
	recorder LoginRecorder
	mfa      *MFA
	rdb      redis.Cmdable
	store    *Store
	issuer   *auth.Issuer
	captchas *Captchas
	guard    *authz.Guard
	cache    AuthCache
	limiter  *redis_rate.Limiter
	limit    redis_rate.Limit
}

// NewSessions returns the session service.
func NewSessions(store *Store, mfa *MFA, issuer *auth.Issuer, captchas *Captchas, guard *authz.Guard, rdb *redis.Client, recorder LoginRecorder, limit LoginLimit) *Sessions {
	return &Sessions{
		recorder: recorder,
		mfa:      mfa,
		rdb:      rdb,
		store:    store,
		issuer:   issuer,
		captchas: captchas,
		guard:    guard,
		cache:    AuthCache{rdb: rdb},
		limiter:  redis_rate.NewLimiter(rdb),
		limit:    redis_rate.Limit{Rate: limit.Attempts, Burst: limit.Attempts, Period: limit.Window},
	}
}

// Login checks the captcha and password. It returns a token, or a
// challenge when the user has enrolled in MFA.
func (s *Sessions) Login(ctx context.Context, in LoginInput) (LoginResult, error) {
	res, userID, err := s.authenticate(ctx, in)
	e := audit.Login{
		Username: in.Username, UserID: userID, Success: err == nil,
		ClientIP: in.ClientIP, UserAgent: in.UserAgent, At: time.Now(),
	}
	switch ae, ok := apperr.As(err); {
	case ok:
		e.Reason = ae.Reason
	case err != nil:
		e.Reason = "internal_error"
	case res.MFARequired:
		e.Reason = "mfa_required"
	}
	if rerr := s.recorder.RecordLogin(ctx, e); rerr != nil {
		return LoginResult{}, errors.Join(err, rerr)
	}
	return res, err
}

// CompleteMFA finishes a sign-in with a TOTP or recovery code. The challenge
// survives a wrong code until it expires, within the login throttle.
func (s *Sessions) CompleteMFA(ctx context.Context, in MFAInput) (auth.Token, error) {
	if err := s.throttle(ctx, "mfa:"+in.Challenge, "ip:"+in.ClientIP); err != nil {
		return auth.Token{}, err
	}
	userID, err := s.rdb.Get(ctx, challengeKey(in.Challenge)).Int64()
	if errors.Is(err, redis.Nil) {
		return auth.Token{}, ErrMFAChallenge
	}
	if err != nil {
		return auth.Token{}, fmt.Errorf("iam: read mfa challenge: %w", err)
	}
	if err := s.mfa.Verify(ctx, userID, in.Code, in.RecoveryCode); err != nil {
		return auth.Token{}, err
	}
	if err := s.rdb.Del(ctx, challengeKey(in.Challenge)).Err(); err != nil {
		return auth.Token{}, fmt.Errorf("iam: drop mfa challenge: %w", err)
	}
	version, status, err := s.store.AuthState(ctx, userID)
	if err != nil {
		return auth.Token{}, err
	}
	if status != StatusActive {
		return auth.Token{}, ErrUserDisabled
	}
	return s.issuer.Issue(userID, version)
}

// Logout revokes every token of the user.
func (s *Sessions) Logout(ctx context.Context, userID int64) error {
	if err := s.store.BumpAuthVersion(ctx, userID); err != nil {
		return err
	}
	return s.cache.forget(ctx, userID)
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
	if v, active, ok := s.cache.get(ctx, userID); ok {
		return v, active, nil
	}
	version, status, err := s.store.AuthState(ctx, userID)
	if err != nil {
		return 0, false, err
	}
	active := status == StatusActive
	if err := s.cache.put(ctx, userID, version, active); err != nil {
		return 0, false, err
	}
	return version, active, nil
}

// authenticate does the work of Login and reports the user it resolved,
// if any, for the audit trail.
func (s *Sessions) authenticate(ctx context.Context, in LoginInput) (LoginResult, *int64, error) {
	if err := s.throttle(ctx, "user:"+in.Username, "ip:"+in.ClientIP); err != nil {
		return LoginResult{}, nil, err
	}
	if err := s.captchas.Verify(ctx, in.CaptchaID, in.Captcha); err != nil {
		return LoginResult{}, nil, err
	}
	u, err := s.store.UserByUsername(ctx, in.Username)
	if errors.Is(err, ErrUserNotFound) {
		// Spend the same time as a real comparison so response timing does
		// not reveal which usernames exist.
		_ = bcrypt.CompareHashAndPassword([]byte(dummyHash), []byte(in.Password))
		return LoginResult{}, nil, ErrBadCredentials
	}
	if err != nil {
		return LoginResult{}, nil, err
	}
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(in.Password)) != nil {
		return LoginResult{}, &u.ID, ErrBadCredentials
	}
	if u.Status != StatusActive {
		return LoginResult{}, &u.ID, ErrUserDisabled
	}
	enrolled, err := s.mfa.Enabled(ctx, u.ID)
	if err != nil {
		return LoginResult{}, &u.ID, err
	}
	if enrolled {
		challenge := randomToken()
		if err := s.rdb.Set(ctx, challengeKey(challenge), u.ID, challengeTTL).Err(); err != nil {
			return LoginResult{}, &u.ID, fmt.Errorf("iam: store mfa challenge: %w", err)
		}
		return LoginResult{MFARequired: true, Challenge: challenge, ExpiresIn: int(challengeTTL.Seconds())}, &u.ID, nil
	}
	tok, err := s.issuer.Issue(u.ID, u.AuthVersion)
	if err != nil {
		return LoginResult{}, &u.ID, err
	}
	return LoginResult{Token: &tok}, &u.ID, nil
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

func challengeKey(c string) string { return "iam:mfa_challenge:" + c }

func randomToken() string {
	var b [24]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never returns an error
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// dummyHash is a bcrypt hash of a discarded random secret, compared against
// when the username does not exist.
const dummyHash = "$2a$10$7qB8ctm6OrrcsR95xTH69uxjkyKT7w/04QVi78tcekRpJx68RRQNC"

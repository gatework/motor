package iam

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/secretbox"
)

const (
	totpPeriod        = 30
	recoveryCodeCount = 10
)

// Errors returned by multi-factor authentication.
var (
	ErrMFAUnavailable = apperr.New(apperr.KindUnavailable, "iam.mfa_unavailable", "服务器未配置多因素认证密钥")
	ErrMFACode        = apperr.New(apperr.KindInvalid, "iam.mfa_code_invalid", "验证码错误或已使用")
	ErrMFAState       = apperr.New(apperr.KindConflict, "iam.mfa_state", "多因素认证状态不允许此操作")
	ErrPassword       = apperr.New(apperr.KindInvalid, "iam.password_invalid", "当前密码不正确")
)

// UserMFA is a user's TOTP enrolment. Secrets are sealed with the account
// key and bound to the user ID.
type UserMFA struct {
	UserID        int64 `gorm:"primaryKey"`
	Secret        []byte
	PendingSecret []byte
	Enabled       bool
	EnabledAt     *time.Time
	LastStep      int64
	UpdatedAt     time.Time
}

// TableName implements gorm's tabler.
func (UserMFA) TableName() string { return "user_mfa" }

// RecoveryCode is a one-time code that replaces a TOTP code.
type RecoveryCode struct {
	ID        int64
	UserID    int64
	CodeHash  string
	UsedAt    *time.Time
	CreatedAt time.Time
}

// TableName implements gorm's tabler.
func (RecoveryCode) TableName() string { return "user_recovery_codes" }

// MFAStatus describes a user's enrolment.
type MFAStatus struct {
	Enabled           bool       `json:"enabled"`
	Pending           bool       `json:"pending"`
	EnabledAt         *time.Time `json:"enabledAt"`
	RecoveryCodesLeft int        `json:"recoveryCodesLeft"`
}

// MFASetup is what an authenticator app needs to enrol.
type MFASetup struct {
	Secret     string `json:"secret"`
	OTPAuthURL string `json:"otpauthUrl"`
}

// MFA manages TOTP enrolment and verification.
type MFA struct {
	db  *gorm.DB
	box *secretbox.Box // nil when no key is configured
	now func() time.Time
}

// NewMFA returns the MFA service. box may be nil, which disables enrolment
// but still lets users without MFA sign in.
func NewMFA(db *gorm.DB, box *secretbox.Box) *MFA {
	return &MFA{db: db, box: box, now: time.Now}
}

// Status returns the user's enrolment.
func (s *MFA) Status(ctx context.Context, userID int64) (MFAStatus, error) {
	db := s.db.WithContext(ctx)
	var m UserMFA
	err := db.Take(&m, "user_id = ?", userID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return MFAStatus{}, nil
	}
	if err != nil {
		return MFAStatus{}, fmt.Errorf("iam: mfa status: %w", err)
	}
	var left int64
	if err := db.Model(&RecoveryCode{}).Where("user_id = ? AND used_at IS NULL", userID).Count(&left).Error; err != nil {
		return MFAStatus{}, fmt.Errorf("iam: count recovery codes: %w", err)
	}
	return MFAStatus{Enabled: m.Enabled, Pending: m.PendingSecret != nil, EnabledAt: m.EnabledAt, RecoveryCodesLeft: int(left)}, nil
}

// Enabled reports whether sign-in needs a second factor.
func (s *MFA) Enabled(ctx context.Context, userID int64) (bool, error) {
	st, err := s.Status(ctx, userID)
	return st.Enabled, err
}

// Setup starts enrolment after re-checking the password. The secret is
// pending until Enable confirms a code from it.
func (s *MFA) Setup(ctx context.Context, userID int64, password string) (MFASetup, error) {
	if s.box == nil {
		return MFASetup{}, ErrMFAUnavailable
	}
	u, err := s.checkPassword(ctx, userID, password)
	if err != nil {
		return MFASetup{}, err
	}
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "motor", AccountName: u.Username, Period: totpPeriod})
	if err != nil {
		return MFASetup{}, fmt.Errorf("iam: generate totp: %w", err)
	}
	row := UserMFA{UserID: userID, PendingSecret: s.box.Seal([]byte(key.Secret()), mfaLabel(userID)), UpdatedAt: s.now()}
	err = s.db.WithContext(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "user_id"}},
		DoUpdates: clause.AssignmentColumns([]string{"pending_secret", "updated_at"}),
	}).Create(&row).Error
	if err != nil {
		return MFASetup{}, fmt.Errorf("iam: store pending mfa: %w", err)
	}
	return MFASetup{Secret: key.Secret(), OTPAuthURL: key.URL()}, nil
}

// Cancel abandons a pending enrolment.
func (s *MFA) Cancel(ctx context.Context, userID int64) error {
	err := s.db.WithContext(ctx).Model(&UserMFA{}).Where("user_id = ?", userID).
		Updates(map[string]any{"pending_secret": nil, "updated_at": s.now()}).Error
	if err != nil {
		return fmt.Errorf("iam: cancel mfa: %w", err)
	}
	return nil
}

// Enable confirms the pending secret with a code and returns fresh
// recovery codes, shown to the user once.
func (s *MFA) Enable(ctx context.Context, userID int64, code string) ([]string, error) {
	if s.box == nil {
		return nil, ErrMFAUnavailable
	}
	var codes []string
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		m, err := lockMFA(tx, userID)
		if err != nil {
			return err
		}
		if m.PendingSecret == nil {
			return ErrMFAState
		}
		secret, err := s.box.Open(m.PendingSecret, mfaLabel(userID))
		if err != nil {
			return fmt.Errorf("iam: open pending secret: %w", err)
		}
		step, ok := s.check(string(secret), code, 0)
		if !ok {
			return ErrMFACode
		}
		now := s.now()
		err = tx.Model(&UserMFA{}).Where("user_id = ?", userID).Updates(map[string]any{
			"secret": m.PendingSecret, "pending_secret": nil, "enabled": true,
			"enabled_at": now, "last_step": step, "updated_at": now,
		}).Error
		if err != nil {
			return fmt.Errorf("iam: enable mfa: %w", err)
		}
		codes, err = replaceRecoveryCodes(tx, userID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return codes, nil
}

// Disable turns MFA off after checking the password and a current code.
func (s *MFA) Disable(ctx context.Context, userID int64, password, code string) error {
	if _, err := s.checkPassword(ctx, userID, password); err != nil {
		return err
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := s.verifyLocked(tx, userID, code, ""); err != nil {
			return err
		}
		if err := tx.Where("user_id = ?", userID).Delete(&RecoveryCode{}).Error; err != nil {
			return fmt.Errorf("iam: drop recovery codes: %w", err)
		}
		if err := tx.Where("user_id = ?", userID).Delete(&UserMFA{}).Error; err != nil {
			return fmt.Errorf("iam: disable mfa: %w", err)
		}
		return nil
	})
}

// RegenerateRecoveryCodes replaces every recovery code after checking a
// current TOTP code.
func (s *MFA) RegenerateRecoveryCodes(ctx context.Context, userID int64, code string) ([]string, error) {
	var codes []string
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := s.verifyLocked(tx, userID, code, ""); err != nil {
			return err
		}
		var err error
		codes, err = replaceRecoveryCodes(tx, userID)
		return err
	})
	return codes, err
}

// Verify checks a TOTP code or a recovery code during sign-in. Each TOTP
// time step and each recovery code is accepted once.
func (s *MFA) Verify(ctx context.Context, userID int64, code, recovery string) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return s.verifyLocked(tx, userID, code, recovery)
	})
}

// verifySignIn holds the account version and factor consumption together.
// Losing a concurrent claim rolls back the OTP counter or recovery-code use.
func (s *MFA) verifySignIn(ctx context.Context, challenge mfaChallenge, in MFAInput, claim func() error) (string, error) {
	var user User
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.Locking{Strength: "SHARE"}).Select("id", "username", "status", "auth_version").Take(&user, challenge.UserID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrMFAChallenge
			}
			return err
		}
		if user.AuthVersion != challenge.AuthVersion || user.Status != StatusActive {
			return ErrMFAChallenge
		}
		if err := s.verifyLocked(tx, user.ID, in.Code, in.RecoveryCode); err != nil {
			return err
		}
		return claim()
	})
	return user.Username, err
}

func (s *MFA) verifyLocked(tx *gorm.DB, userID int64, code, recovery string) error {
	if s.box == nil {
		return ErrMFAUnavailable
	}
	m, err := lockMFA(tx, userID)
	if err != nil {
		return err
	}
	if !m.Enabled {
		return ErrMFAState
	}
	if recovery != "" {
		return useRecoveryCode(tx, userID, recovery, s.now())
	}
	secret, err := s.box.Open(m.Secret, mfaLabel(userID))
	if err != nil {
		return fmt.Errorf("iam: open mfa secret: %w", err)
	}
	step, ok := s.check(string(secret), code, m.LastStep)
	if !ok {
		return ErrMFACode
	}
	if err := tx.Model(&UserMFA{}).Where("user_id = ?", userID).Update("last_step", step).Error; err != nil {
		return fmt.Errorf("iam: record mfa step: %w", err)
	}
	return nil
}

// check validates code against the current, previous and next time steps
// and returns the matching step, which must be later than lastStep.
func (s *MFA) check(secret, code string, lastStep int64) (int64, bool) {
	code = strings.TrimSpace(code)
	now := s.now()
	for _, skew := range []int64{0, -1, 1} {
		t := now.Add(time.Duration(skew*totpPeriod) * time.Second)
		want, err := totp.GenerateCodeCustom(secret, t, totp.ValidateOpts{Period: totpPeriod, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
		if err != nil {
			return 0, false
		}
		step := t.Unix() / totpPeriod
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 && step > lastStep {
			return step, true
		}
	}
	return 0, false
}

func (s *MFA) checkPassword(ctx context.Context, userID int64, password string) (User, error) {
	var u User
	if err := s.db.WithContext(ctx).Take(&u, userID).Error; err != nil {
		return User{}, notFound(err, ErrUserNotFound)
	}
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)) != nil {
		return User{}, ErrPassword
	}
	return u, nil
}

func lockMFA(tx *gorm.DB, userID int64) (UserMFA, error) {
	var m UserMFA
	err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&m, "user_id = ?", userID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return UserMFA{}, ErrMFAState
	}
	if err != nil {
		return UserMFA{}, fmt.Errorf("iam: lock mfa: %w", err)
	}
	return m, nil
}

func replaceRecoveryCodes(tx *gorm.DB, userID int64) ([]string, error) {
	if err := tx.Where("user_id = ?", userID).Delete(&RecoveryCode{}).Error; err != nil {
		return nil, fmt.Errorf("iam: drop recovery codes: %w", err)
	}
	codes := make([]string, recoveryCodeCount)
	rows := make([]RecoveryCode, recoveryCodeCount)
	for i := range codes {
		var b [5]byte
		_, _ = rand.Read(b[:]) // crypto/rand.Read never returns an error
		c := hex.EncodeToString(b[:])
		codes[i] = c[:5] + "-" + c[5:]
		rows[i] = RecoveryCode{UserID: userID, CodeHash: hashRecoveryCode(codes[i])}
	}
	if err := tx.Create(&rows).Error; err != nil {
		return nil, fmt.Errorf("iam: store recovery codes: %w", err)
	}
	return codes, nil
}

func useRecoveryCode(tx *gorm.DB, userID int64, code string, now time.Time) error {
	res := tx.Model(&RecoveryCode{}).
		Where("user_id = ? AND code_hash = ? AND used_at IS NULL", userID, hashRecoveryCode(code)).
		Update("used_at", now)
	if res.Error != nil {
		return fmt.Errorf("iam: use recovery code: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrMFACode
	}
	return nil
}

// hashRecoveryCode hashes a normalised recovery code. Codes carry 40 bits
// of randomness and are single use, so an unsalted SHA-256 suffices.
func hashRecoveryCode(code string) string {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(code), "-", ""))
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:])
}

func mfaLabel(userID int64) string { return "mfa:" + strconv.FormatInt(userID, 10) }

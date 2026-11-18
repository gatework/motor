// Package auth issues and verifies session tokens and authenticates requests.
//
// A token is an HS256 JWT that names the user and the user's auth version.
// Bumping the version in the database revokes every token issued before,
// which is how logout, password changes and role changes take effect.
package auth

import (
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// ErrInvalidToken reports a token that is malformed, forged or expired.
var ErrInvalidToken = errors.New("auth: invalid token")

// Claims are the verified contents of a token.
type Claims struct {
	UserID    int64
	Version   int64
	ExpiresAt time.Time
}

// Token is an issued token and its expiry.
type Token struct {
	Value     string    `json:"token"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// Issuer signs and verifies tokens with one secret.
type Issuer struct {
	secret []byte
	ttl    time.Duration
	now    func() time.Time
}

// NewIssuer returns an issuer. secret must be at least 32 bytes.
func NewIssuer(secret []byte, ttl time.Duration, now func() time.Time) (*Issuer, error) {
	if len(secret) < 32 {
		return nil, errors.New("auth: secret must be at least 32 bytes")
	}
	if ttl <= 0 {
		return nil, errors.New("auth: token ttl must be positive")
	}
	if now == nil {
		now = time.Now
	}
	return &Issuer{secret: secret, ttl: ttl, now: now}, nil
}

type jwtClaims struct {
	jwt.RegisteredClaims

	Version int64 `json:"ver"`
}

// Issue signs a token for the user at the given auth version.
func (i *Issuer) Issue(userID, version int64) (Token, error) {
	now := i.now()
	exp := now.Add(i.ttl)
	claims := jwtClaims{
		Subject:   strconv.FormatInt(userID, 10),
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(exp),
		Issuer:    "motor",
		Version:   version,
	}
	s, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(i.secret)
	if err != nil {
		return Token{}, fmt.Errorf("auth: sign: %w", err)
	}
	return Token{Value: s, ExpiresAt: exp}, nil
}

// Verify checks the signature and expiry and returns the claims.
func (i *Issuer) Verify(raw string) (Claims, error) {
	var c jwtClaims
	_, err := jwt.ParseWithClaims(raw, &c, func(*jwt.Token) (any, error) { return i.secret, nil },
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer("motor"),
		jwt.WithExpirationRequired(),
		jwt.WithTimeFunc(i.now),
	)
	if err != nil {
		return Claims{}, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	id, err := strconv.ParseInt(c.Subject, 10, 64)
	if err != nil || id <= 0 {
		return Claims{}, fmt.Errorf("%w: bad subject", ErrInvalidToken)
	}
	return Claims{UserID: id, Version: c.Version, ExpiresAt: c.ExpiresAt.Time}, nil
}

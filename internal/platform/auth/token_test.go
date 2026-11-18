package auth_test

import (
	"errors"
	"testing"
	"time"

	"github.com/gatework/motor/internal/platform/auth"
)

var secret = []byte("0123456789abcdef0123456789abcdef")

func TestIssuer_IssueVerify(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 17, 8, 0, 0, 0, time.UTC)
	iss, err := auth.NewIssuer(secret, time.Hour, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	tok, err := iss.Issue(42, 7)
	if err != nil {
		t.Fatal(err)
	}
	got, err := iss.Verify(tok.Value)
	if err != nil {
		t.Fatal(err)
	}
	if got.UserID != 42 || got.Version != 7 || !got.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("Verify() = %+v", got)
	}
}

func TestIssuer_VerifyRejects(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 17, 8, 0, 0, 0, time.UTC)
	clock := now
	iss, err := auth.NewIssuer(secret, time.Hour, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	tok, err := iss.Issue(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	other, err := auth.NewIssuer([]byte("ffffffffffffffffffffffffffffffff"), time.Hour, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		issuer *auth.Issuer
		token  string
	}{
		{"garbage", iss, "not-a-token"},
		{"tampered", iss, tok.Value + "x"},
		{"other secret", other, tok.Value},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := tt.issuer.Verify(tt.token); !errors.Is(err, auth.ErrInvalidToken) {
				t.Fatalf("Verify() error = %v, want ErrInvalidToken", err)
			}
		})
	}
}

func TestIssuer_VerifyExpired(t *testing.T) {
	t.Parallel()
	clock := time.Date(2026, 11, 17, 8, 0, 0, 0, time.UTC)
	iss, err := auth.NewIssuer(secret, time.Minute, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	tok, err := iss.Issue(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	later, err := auth.NewIssuer(secret, time.Minute, func() time.Time { return clock.Add(2 * time.Minute) })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := later.Verify(tok.Value); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("Verify() error = %v, want ErrInvalidToken", err)
	}
}

func TestNewIssuer_RejectsShortSecret(t *testing.T) {
	t.Parallel()
	if _, err := auth.NewIssuer([]byte("short"), time.Hour, nil); err == nil {
		t.Fatal("NewIssuer() accepted a short secret")
	}
}

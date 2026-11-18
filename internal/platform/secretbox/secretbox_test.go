package secretbox_test

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/gatework/motor/internal/platform/secretbox"
)

func TestBox_SealOpen(t *testing.T) {
	t.Parallel()
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	b, err := secretbox.New(key)
	if err != nil {
		t.Fatal(err)
	}
	sealed := b.Seal([]byte("JBSWY3DPEHPK3PXP"), "mfa:1")
	got, err := b.Open(sealed, "mfa:1")
	if err != nil || string(got) != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("Open() = %q, %v", got, err)
	}
	if _, err := b.Open(sealed, "mfa:2"); !errors.Is(err, secretbox.ErrOpen) {
		t.Fatalf("Open() with another label = %v, want ErrOpen", err)
	}
	if _, err := secretbox.New("c2hvcnQ="); err == nil {
		t.Fatal("New() accepted a short key")
	}
}

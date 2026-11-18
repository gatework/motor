package upload_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/motor/internal/platform/upload"
)

func TestStore_Save(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := upload.New(dir, "/uploads/", 8)

	url, err := s.Save(t.Context(), "avatar", ".PNG", []string{".png"}, strings.NewReader("12345678"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(url, "/uploads/avatar/") || !strings.HasSuffix(url, ".png") {
		t.Fatalf("Save() = %q", url)
	}
	b, err := os.ReadFile(filepath.Join(dir, strings.TrimPrefix(url, "/uploads/")))
	if err != nil || string(b) != "12345678" {
		t.Fatalf("stored %q, %v", b, err)
	}

	if _, err := s.Save(t.Context(), "avatar", ".png", []string{".png"}, strings.NewReader("123456789")); !errors.Is(err, upload.ErrTooLarge) {
		t.Fatalf("oversized Save() = %v, want ErrTooLarge", err)
	}
	if _, err := s.Save(t.Context(), "avatar", ".exe", []string{".png"}, strings.NewReader("x")); !errors.Is(err, upload.ErrType) {
		t.Fatalf("Save(.exe) = %v, want ErrType", err)
	}
	entries, err := os.ReadDir(filepath.Dir(filepath.Join(dir, strings.TrimPrefix(url, "/uploads/"))))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("left %d files behind, want only the saved one", len(entries))
	}
}

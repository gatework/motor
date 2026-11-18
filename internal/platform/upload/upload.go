// Package upload stores user-supplied files on local disk and serves them
// under a URL prefix.
package upload

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gatework/motor/internal/platform/apperr"
)

// Errors returned by Save.
var (
	ErrTooLarge = apperr.New(apperr.KindInvalid, "upload.too_large", "文件超过大小限制")
	ErrType     = apperr.New(apperr.KindInvalid, "upload.type_not_allowed", "不支持的文件类型")
)

// Store writes files under Dir and names them by URLPrefix.
type Store struct {
	dir       string
	urlPrefix string
	maxBytes  int64
}

// New returns a store rooted at dir, served at urlPrefix (such as
// "/uploads").
func New(dir, urlPrefix string, maxBytes int64) *Store {
	return &Store{dir: dir, urlPrefix: strings.TrimRight(urlPrefix, "/"), maxBytes: maxBytes}
}

// Dir is the root directory on disk.
func (s *Store) Dir() string { return s.dir }

// URLPrefix is the path the files are served under.
func (s *Store) URLPrefix() string { return s.urlPrefix }

// Save writes r to a new file in category with a random name and the given
// extension, and returns its URL path. The write is atomic: a partial file
// is never visible.
func (s *Store) Save(ctx context.Context, category, ext string, allowed []string, r io.Reader) (string, error) {
	ext = strings.ToLower(ext)
	if !slices.Contains(allowed, ext) {
		return "", ErrType
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("upload: %w", err)
	}
	sub := filepath.Join(filepath.Base(category), time.Now().Format("200601"))
	dir := filepath.Join(s.dir, sub)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", fmt.Errorf("upload: mkdir: %w", err)
	}
	name := randomName() + ext
	tmp, err := os.CreateTemp(dir, ".upload-*")
	if err != nil {
		return "", fmt.Errorf("upload: create: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // no-op after rename
	n, err := io.Copy(tmp, io.LimitReader(r, s.maxBytes+1))
	if err == nil && n > s.maxBytes {
		err = ErrTooLarge
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil && cerr != nil {
		err = cerr
	}
	if errors.Is(err, ErrTooLarge) {
		return "", ErrTooLarge
	}
	if err != nil {
		return "", fmt.Errorf("upload: write: %w", err)
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, name)); err != nil {
		return "", fmt.Errorf("upload: rename: %w", err)
	}
	return path.Join(s.urlPrefix, filepath.ToSlash(sub), name), nil
}

func randomName() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never returns an error
	return hex.EncodeToString(b[:])
}

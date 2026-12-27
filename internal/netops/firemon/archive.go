package firemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	fm "github.com/gatework/firemon"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store"
)

// snapshotArchive addresses immutable source documents by their SHA-256.
// Keeping the native input permits re-parsing with an upgraded model.
type snapshotArchive struct {
	files    *store.Store
	maxBytes int
}
type archivedSource struct {
	Model    int    `json:"model"`
	Vendor   string `json:"vendor"`
	Complete bool   `json:"complete"`
	Text     string `json:"text"`
	Context  string `json:"context,omitempty"`
}

func openArchive(root string, maxBytes int) (*snapshotArchive, error) {
	files, err := store.Open(root)
	if err != nil {
		return nil, fmt.Errorf("firemon: open source archive: %w", err)
	}
	return &snapshotArchive{files, maxBytes}, nil
}
func (a *snapshotArchive) Archive(ctx context.Context, p publication) (string, error) {
	b, err := json.Marshal(archivedSource{Model: fm.ModelVersion, Vendor: p.inst.Vendor, Complete: p.complete, Text: p.text, Context: p.inst.Context})
	if err != nil {
		return "", fmt.Errorf("firemon: encode source: %w", err)
	}
	rev := string(evidence.DigestOf(b))
	if _, err = a.files.Write(ctx, rev+".json", b); err != nil {
		return "", fmt.Errorf("firemon: write source: %w", err)
	}
	return rev, nil
}

func (a *snapshotArchive) Load(ctx context.Context, revision string) (*fm.Firewall, error) {
	raw, err := a.read(ctx, revision)
	if err != nil {
		return nil, err
	}
	if raw.Model != fm.ModelVersion {
		return nil, errors.New("firemon: snapshot model changed; collect again")
	}
	return parseConfig(ctx, Instance{Vendor: raw.Vendor, Context: raw.Context}, raw.Text, a.maxBytes)
}

func (a *snapshotArchive) read(ctx context.Context, revision string) (archivedSource, error) {
	if len(revision) != sha256.Size*2 {
		return archivedSource{}, errors.New("firemon: invalid snapshot revision")
	}
	if _, err := hex.DecodeString(revision); err != nil {
		return archivedSource{}, fmt.Errorf("firemon: invalid snapshot revision: %w", err)
	}
	b, err := a.files.Read(ctx, revision+".json", 6*int64(a.maxBytes)+1024)
	if err != nil {
		return archivedSource{}, fmt.Errorf("firemon: read snapshot: %w", err)
	}
	if string(evidence.DigestOf(b)) != revision {
		return archivedSource{}, errors.New("firemon: snapshot digest mismatch")
	}
	var raw archivedSource
	if err := json.Unmarshal(b, &raw); err != nil {
		return archivedSource{}, ErrConfigInvalid
	}
	return raw, nil
}

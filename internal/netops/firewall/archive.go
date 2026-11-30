package firewall

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	fm "github.com/gatework/firemon"
	"github.com/gatework/netops/store"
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
		return nil, fmt.Errorf("firewall: open source archive: %w", err)
	}
	return &snapshotArchive{files, maxBytes}, nil
}
func digest(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }
func (a *snapshotArchive) Archive(ctx context.Context, p publication) (string, error) {
	b, err := json.Marshal(archivedSource{Model: fm.ModelVersion, Vendor: p.inst.Vendor, Complete: p.complete, Text: p.text, Context: p.inst.Context})
	if err != nil {
		return "", fmt.Errorf("firewall: encode source: %w", err)
	}
	rev := digest(b)
	if _, err = a.files.Write(ctx, rev+".json", b); err != nil {
		return "", fmt.Errorf("firewall: write source: %w", err)
	}
	return rev, nil
}
func (a *snapshotArchive) Load(ctx context.Context, revision string) (*fm.Firewall, error) {
	if len(revision) != sha256.Size*2 {
		return nil, errors.New("firewall: invalid snapshot revision")
	}
	if _, err := hex.DecodeString(revision); err != nil {
		return nil, fmt.Errorf("firewall: invalid snapshot revision: %w", err)
	}
	b, err := a.files.Read(ctx, revision+".json", 6*int64(a.maxBytes)+1024)
	if err != nil {
		return nil, fmt.Errorf("firewall: read snapshot: %w", err)
	}
	if digest(b) != revision {
		return nil, errors.New("firewall: snapshot digest mismatch")
	}
	var raw archivedSource
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, ErrConfigInvalid
	}
	if raw.Model != fm.ModelVersion {
		return nil, errors.New("firewall: snapshot model changed; collect again")
	}
	return parseConfig(ctx, Instance{Vendor: raw.Vendor, Context: raw.Context}, raw.Text, a.maxBytes)
}

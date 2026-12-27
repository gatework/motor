package firemon

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	fm "github.com/gatework/firemon"
	"github.com/gatework/netops/v2/evidence"
)

func TestCataloguePreservesNativeEvidence(t *testing.T) {
	t.Parallel()
	text := readConfig(t, "panos.set")
	fw, err := parseConfig(t.Context(), Instance{Vendor: "paloalto"}, text, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	proj, err := project(fw)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range proj.objects {
		if o.Kind != KindRule || o.NativeID != "permit-web" {
			continue
		}
		var e CatalogueEvidence
		if err := json.Unmarshal(o.Evidence, &e); err != nil {
			t.Fatal(err)
		}
		if e.Resolution != "exact" || strings.Join(e.Sources, ",") != "192.0.2.10" || strings.Join(e.Destinations, ",") != "198.51.100.20" || e.Services != "tcp/443" || len(e.Lines) != 7 {
			t.Fatalf("unexpected catalogue evidence: %+v", e)
		}
		for _, line := range e.Lines {
			if !strings.Contains(text, line) {
				t.Fatalf("unexpected native line %q", line)
			}
		}
		return
	}
	t.Fatal("missing rule")
}

func TestSnapshotDisplayRedactsWholeSensitiveBlocks(t *testing.T) {
	t.Parallel()
	in := "configuration\r\nset password value\n-----BEGIN PRIVATE KEY-----\nprivate-content\n-----END PRIVATE KEY-----\nend"
	if got := displaySource(in); got != "configuration\n# [redacted]\n# [redacted]\n# [redacted]\n# [redacted]\nend" {
		t.Fatalf("source display = %q", got)
	}
}

func TestLegacySnapshotKeepsNativeLinesAndRequiresCurrentModelForChange(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	raw := archivedSource{Model: fm.ModelVersion - 1, Vendor: "paloalto", Complete: true, Text: readConfig(t, "panos.set")}
	s := NewService(nil, nil, nil, nil, nil, Config{SnapshotDir: t.TempDir()})
	archive, err := openArchive(s.cfg.SnapshotDir, s.cfg.MaxConfigBytes)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	revision := string(evidence.DigestOf(body))
	if _, err := archive.files.Write(ctx, revision+".json", body); err != nil {
		t.Fatal(err)
	}
	if _, err := archive.Load(ctx, revision); err == nil {
		t.Fatal("change workflow accepted a legacy model")
	}
	snap := Snapshot{ID: 7, Vendor: raw.Vendor, Revision: revision, SourceDigest: string(evidence.DigestString(raw.Text))}
	rules := []Object{
		{SnapshotID: 7, Kind: KindRule, NativeID: "permit-web"},
		{SnapshotID: 8, Kind: KindRule, NativeID: "permit-web"},
		{SnapshotID: 7, Kind: KindRule, NativeID: "other-rule"},
	}
	if err := s.historicalEvidence(ctx, snap, rules); err != nil {
		t.Fatal(err)
	}
	var ev CatalogueEvidence
	if err := json.Unmarshal(rules[0].Evidence, &ev); err != nil {
		t.Fatal(err)
	}
	if len(ev.Lines) != 7 || ev.Resolution != "native-only" || len(ev.Sources) != 0 || ev.Services != "" {
		t.Fatalf("unexpected legacy rule evidence: %+v", ev)
	}
	if len(rules[1].Evidence) != 0 || len(rules[2].Evidence) != 0 {
		t.Fatal("evidence attributed to a different snapshot or rule")
	}
	snap.SourceDigest = "different"
	if err := s.historicalEvidence(ctx, snap, rules[1:]); err == nil {
		t.Fatal("accepted a mismatched archived source")
	}
	if sameNativeRecord(json.RawMessage(`{"id":9007199254740992}`), json.RawMessage(`{"id":9007199254740993}`)) {
		t.Fatal("distinct positional records compare equal")
	}
}

func TestSnapshotParserIdentity(t *testing.T) {
	t.Parallel()
	// The early console's label is an alias only for model 16. A newer
	// SDK must reparse those snapshots, even when the text is unchanged.
	current := fmt.Sprintf("firemon/model%d", fm.ModelVersion)
	if got := parserVersion(); got != current {
		t.Fatalf("snapshot parser label = %q, want %q", got, current)
	}
	for label, want := range map[string]bool{
		current:                   true,
		"firemon/v0.23.0-model16": fm.ModelVersion == 16,
		"firemon/v0.24.0-model16": fm.ModelVersion == 16,
		"firemon/v0.23.0-model15": false,
		"firemon/v0.23.0-model19": false,
		"firemon/v0.24.0-model19": false,
		"firemon/model19":         false,
		"firemon/unknown-model16": false,
		"":                        false,
	} {
		if got := (Snapshot{ParserVersion: label}).usesCurrentParser(); got != want {
			t.Errorf("parser %q: got %v, want %v", label, got, want)
		}
	}
}

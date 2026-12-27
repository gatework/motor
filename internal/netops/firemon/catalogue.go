package firemon

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"

	fm "github.com/gatework/firemon"
	"github.com/gatework/netops/v2/evidence"
)

// CatalogueEvidence belongs to exactly one projected object in one snapshot.
// Partial or conditional matches remain marked even when some operands resolved.
type CatalogueEvidence struct {
	Lines        []string `json:"lines,omitempty"`
	Sources      []string `json:"sources,omitempty"`
	Destinations []string `json:"destinations,omitempty"`
	Services     string   `json:"services,omitempty"`
	Resolution   string   `json:"resolution,omitempty"`
}

var sensitiveStatement = regexp.MustCompile(`(?i)(password|passwd|phash|secret|private[-_ ]?key|pre-shared|api[-_]?key|access[-_]?token|auth[-_]?token|community|authentication-key|master-key|credential|passphrase|encrypted-key|key-string|authentication-string)\b|[a-z][a-z0-9+.\-]*://[^\s/@]+:[^\s/@]+@|-----BEGIN |-----END `)

// displaySource preserves line numbers and suppresses credential lines and PEM blocks.
func displaySource(src string) string {
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	block := false
	for i, line := range lines {
		if strings.Contains(line, "-----BEGIN ") {
			block = true
		}
		if block || sensitiveStatement.MatchString(line) {
			lines[i] = "# [redacted]"
		}
		if strings.Contains(line, "-----END ") {
			block = false
		}
	}
	return strings.Join(lines, "\n")
}

func catalogueEvidence(fw *fm.Firewall, kind Kind, id string, record any) CatalogueEvidence {
	cfg := fw.Config()
	sourceKind := strings.ReplaceAll(string(kind), "_", "-")
	lines := cfg.Source[fm.SourceKey(sourceKind, id)]
	var out CatalogueEvidence
	switch v := record.(type) {
	case fm.Route:
		lines = cfg.Source[fm.SourceKey(fm.SourceRoute, fm.RouteSourceName(v))]
	case fm.NATRuleSpec:
		lines = cfg.NATSource(v.VirtualRouter, v.TableSide(), v.ID)
	case fm.StaticMappingSpec:
		lines = cfg.NATSource(v.VirtualRouter, fm.NATKindUnset, v.ID)
	case fm.SecurityRuleSpec:
		if rule, ok := fw.Rule(v.ID); ok {
			out.Resolution = "unresolved"
			if match, certain := rule.Certain(); certain {
				out.Sources = formatRanges(match.Src.Ranges())
				out.Destinations = formatRanges(match.Dst.Ranges())
				out.Services = match.Service.String()
				out.Resolution = "exact"
				if !rule.Decidable() || rule.Conditional() || rule.Scheduled() {
					out.Resolution = "conditional"
				}
			}
		}
	case fm.AddressGroup:
		if len(lines) == 0 {
			lines = cfg.Source[fm.SourceKey(fm.SourceAddress, id)]
		}
	}
	if slices.ContainsFunc(lines, sensitiveStatement.MatchString) {
		return out
	}
	out.Lines = lines
	return out
}

type sourceView struct {
	SnapshotID int64  `json:"snapshotId"`
	InstanceID int64  `json:"instanceId"`
	Text       string `json:"text"`
}

// source reads the content-addressed input of the selected observation, including older snapshots.
func (s *Service) source(ctx context.Context, id int64) (sourceView, error) {
	snap, err := s.Snapshot(ctx, id)
	if err != nil {
		return sourceView{}, err
	}
	raw, err := s.archivedInput(ctx, snap)
	if err != nil {
		return sourceView{}, err
	}
	return sourceView{SnapshotID: id, InstanceID: snap.InstanceID, Text: displaySource(raw.Text)}, nil
}

func (s *Service) archivedInput(ctx context.Context, snap Snapshot) (archivedSource, error) {
	archive, err := openArchive(s.cfg.SnapshotDir, s.cfg.MaxConfigBytes)
	if err != nil {
		return archivedSource{}, err
	}
	raw, err := archive.read(ctx, snap.Revision)
	if err != nil {
		return archivedSource{}, err
	}
	if string(evidence.DigestString(raw.Text)) != snap.SourceDigest || raw.Vendor != snap.Vendor || raw.Context != snap.Context {
		return archivedSource{}, fmt.Errorf("firemon: snapshot source mismatch")
	}
	return raw, nil
}

func (s *Service) historicalEvidence(ctx context.Context, snap Snapshot, objects []Object) error {
	missing := false
	for _, o := range objects {
		if len(o.Evidence) == 0 {
			missing = true
			break
		}
	}
	if !missing {
		return nil
	}
	raw, err := s.archivedInput(ctx, snap)
	if err != nil {
		return err
	}
	legacy := raw.Model != fm.ModelVersion || !snap.usesCurrentParser()
	fw, err := parseConfig(ctx, Instance{Vendor: raw.Vendor, Context: raw.Context}, raw.Text, s.cfg.MaxConfigBytes)
	if err != nil {
		if legacy && ctx.Err() == nil {
			// The saved detail remains readable when the current parser cannot recover lines.
			return nil
		}
		return err
	}
	if !legacy && fw.Fingerprint() != snap.SemanticDigest {
		return fmt.Errorf("firemon: historical catalogue digest mismatch")
	}
	proj, err := project(fw)
	if err != nil {
		return err
	}
	// Position and scope distinguish native IDs reused across routing tables.
	index := make(map[struct {
		kind     Kind
		position int
	}]Object, len(proj.objects))
	for _, o := range proj.objects {
		index[struct {
			kind     Kind
			position int
		}{o.Kind, o.Position}] = o
	}
	for i, o := range objects {
		match, ok := index[struct {
			kind     Kind
			position int
		}{o.Kind, o.Position}]
		if !ok || len(o.Evidence) != 0 || o.SnapshotID != snap.ID || match.NativeID != o.NativeID || match.Scope != o.Scope {
			continue
		}
		if !legacy {
			objects[i].Evidence = match.Evidence
			continue
		}
		// Routes and policy bindings use a positional native ID, so require the
		// stored record itself to agree before attributing configuration lines.
		if (o.Kind == KindRoute || o.Kind == KindRuleBinding) && !sameNativeRecord(o.Detail, match.Detail) {
			continue
		}
		var current CatalogueEvidence
		if err := json.Unmarshal(match.Evidence, &current); err != nil {
			return err
		}
		// The archive proves the native statements. Semantic conclusions require
		// a published snapshot of the current model.
		objects[i].Evidence, err = json.Marshal(CatalogueEvidence{Lines: current.Lines, Resolution: "native-only"})
		if err != nil {
			return err
		}
	}
	return nil
}

func sameNativeRecord(a, b json.RawMessage) bool {
	var records [2]any
	for i, raw := range [2]json.RawMessage{a, b} {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if err := decoder.Decode(&records[i]); err != nil {
			return false
		}
	}
	return reflect.DeepEqual(records[0], records[1])
}

type importPreview struct {
	BaseSnapshotID  int64        `json:"baseSnapshotId"`
	InstanceID      int64        `json:"instanceId"`
	SourceDigest    string       `json:"sourceDigest"`
	Complete        bool         `json:"complete"`
	Counts          map[Kind]int `json:"counts"`
	Diagnostics     []Diagnostic `json:"diagnostics"`
	DiagnosticCount int          `json:"diagnosticCount"`
}

type previewInput struct {
	Text string `json:"text" binding:"required"`
}

func (s *Service) previewImport(ctx context.Context, id int64, in previewInput) (importPreview, error) {
	inst, err := s.instance(ctx, s.db, id)
	if err != nil {
		return importPreview{}, err
	}
	if inst.ArchivedAt != nil {
		return importPreview{}, ErrArchived
	}
	if err := ensureNoActiveCapture(s.db.WithContext(ctx), []int64{id}); err != nil {
		return importPreview{}, err
	}
	fw, err := parseConfig(ctx, inst, in.Text, s.cfg.MaxConfigBytes)
	if err != nil {
		return importPreview{}, err
	}
	p, err := project(fw)
	if err != nil {
		return importPreview{}, err
	}
	return importPreview{BaseSnapshotID: deref(inst.CurrentSnapshotID), InstanceID: id, SourceDigest: string(evidence.DigestString(in.Text)), Complete: p.complete && len(p.objects) > 0,
		Counts: p.counts, Diagnostics: nonNilSlice(p.diagnostics), DiagnosticCount: p.diagnosticCount}, nil
}

func encodeEvidence(fw *fm.Firewall, kind Kind, id string, record any) json.RawMessage {
	return mustJSON(catalogueEvidence(fw, kind, id, record))
}

package firemon

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/motor/internal/platform/database"

	fm "github.com/gatework/firemon"
	"github.com/gatework/netops/v2/evidence"
)

const insertBatch = 1000

// Firemon versions the configuration shape and fingerprint together. A
// package release number would misidentify the parser after an SDK update.
func parserVersion() string { return fmt.Sprintf("firemon/model%d", fm.ModelVersion) }

func (s Snapshot) usesCurrentParser() bool {
	// The pre-release console used two SDK labels for the same model.
	return s.ParserVersion == parserVersion() || (fm.ModelVersion == 16 &&
		(s.ParserVersion == "firemon/v0.23.0-model16" || s.ParserVersion == "firemon/v0.24.0-model16"))
}

// publication is a configuration to turn into a snapshot.
type publication struct {
	expectedSnapshotID *int64
	inst               Instance
	text               string
	complete           bool
	origin             Origin
	capturedAt         *time.Time
}

func (p publication) observationTime(tx *gorm.DB, lock Instance, now time.Time) (time.Time, error) {
	if p.capturedAt != nil {
		return *p.capturedAt, nil
	}
	if p.origin != OriginImport || deref(p.expectedSnapshotID) == 0 || lock.BasisObservedAt == nil {
		return now, nil
	}
	var previous Snapshot
	if err := tx.Select("parser_version", "source_digest").Take(&previous, *p.expectedSnapshotID).Error; err != nil {
		return time.Time{}, fmt.Errorf("firemon: load prior import basis: %w", err)
	}
	if previous.ParserVersion != parserVersion() && previous.SourceDigest == string(evidence.DigestString(p.text)) {
		// Re-parsing the same archived input preserves the last observation time.
		return *lock.BasisObservedAt, nil
	}
	return now, nil
}

func lockPublication(tx *gorm.DB, p publication) (Instance, error) {
	var lock Instance
	err := tx.Select("id", "current_snapshot_id", "version", "archived_at", "last_observed_at", "basis_observed_at", "last_incomplete_capture_at").
		Clauses(clause.Locking{Strength: "UPDATE"}).Take(&lock, p.inst.ID).Error
	if err != nil {
		return lock, notFound(err, ErrInstanceNotFound, "lock snapshot owner")
	}
	if lock.ArchivedAt != nil {
		return lock, ErrArchived
	}
	if p.expectedSnapshotID != nil && *p.expectedSnapshotID != deref(lock.CurrentSnapshotID) {
		return lock, ErrConflict
	}
	return lock, nil
}

// publish archives each configuration by revision. Only a complete observation
// can advance the policy basis. An incomplete live capture also records when
// the device could no longer confirm the last complete configuration.
func (r *Runner) publish(ctx context.Context, p publication) (int64, error) {
	fw, err := parseConfig(ctx, p.inst, p.text, r.svc.cfg.MaxConfigBytes)
	if err != nil {
		return 0, err
	}
	proj, err := project(fw)
	if err != nil {
		return 0, err
	}
	revision, err := r.store.Archive(ctx, p)
	if err != nil {
		return 0, fmt.Errorf("firemon: archive snapshot: %w", err)
	}
	complete := p.complete && proj.complete

	var id int64
	err = r.svc.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		lock, err := lockPublication(tx, p)
		if err != nil {
			return err
		}
		var existing Snapshot
		err = tx.Select("id").Take(&existing, "instance_id = ? AND revision = ?", p.inst.ID, revision).Error
		switch {
		case err == nil:
			id = existing.ID
		case errors.Is(err, gorm.ErrRecordNotFound):
			if id, err = insertSnapshot(tx, p, fw, revision, proj, complete); err != nil {
				return err
			}
		default:
			return fmt.Errorf("firemon: find snapshot: %w", err)
		}
		observed, err := p.observationTime(tx, lock, r.svc.now())
		if err != nil {
			return err
		}
		changes := map[string]any{}
		if lock.LastObservedAt == nil || !observed.Before(*lock.LastObservedAt) {
			changes["latest_snapshot_id"], changes["last_observed_at"], changes["last_origin"] = id, observed, p.origin
		}
		if complete && (lock.BasisObservedAt == nil || !observed.Before(*lock.BasisObservedAt)) {
			changes["current_snapshot_id"], changes["basis_observed_at"] = id, observed
		}
		if !complete && p.origin == OriginCapture && (lock.LastIncompleteCaptureAt == nil || observed.After(*lock.LastIncompleteCaptureAt)) {
			changes["last_incomplete_capture_at"] = observed
		}
		if len(changes) > 0 {
			res := tx.Model(&Instance{}).Where("id = ? AND version = ? AND archived_at IS NULL", lock.ID, lock.Version).Updates(changes)
			return database.Affected(res, ErrConflict)
		}
		return nil
	})
	return id, err
}

func insertSnapshot(tx *gorm.DB, p publication, fw *fm.Firewall, revision string, proj projection, complete bool) (int64, error) {
	snap := Snapshot{
		InstanceID: p.inst.ID, Revision: revision, Origin: p.origin, Vendor: p.inst.Vendor, Context: p.inst.Context,
		Software: proj.software, ParserVersion: parserVersion(), SemanticDigest: fw.Fingerprint(),
		SourceDigest: string(evidence.DigestString(p.text)), SourceBytes: len(p.text), Complete: complete,
		DiagnosticCount: proj.diagnosticCount, Diagnostics: mustJSON(nonNilSlice(proj.diagnostics)),
		ObjectCounts: mustJSON(proj.counts), Networks: proj.networks, ZoneNetworks: mustJSON(proj.zoneNetworks),
		CapturedAt: p.capturedAt,
	}
	if err := tx.Create(&snap).Error; err != nil {
		return 0, fmt.Errorf("firemon: create snapshot: %w", err)
	}
	if len(proj.objects) == 0 {
		return snap.ID, nil
	}
	for i := range proj.objects {
		proj.objects[i].SnapshotID = snap.ID
	}
	if err := tx.CreateInBatches(&proj.objects, insertBatch).Error; err != nil {
		return 0, fmt.Errorf("firemon: create objects: %w", err)
	}
	ids := make(map[objectKey]int64, len(proj.objects))
	for _, o := range proj.objects {
		ids[objectKey{o.Kind, o.NativeID}] = o.ID
	}
	seen := map[ObjectRef]bool{}
	refs := make([]ObjectRef, 0, len(proj.refs))
	for _, ref := range proj.refs {
		from, okFrom := ids[ref.from]
		to, okTo := ids[ref.to]
		e := ObjectRef{SnapshotID: snap.ID, FromID: from, ToID: to, Role: ref.role}
		if !okFrom || !okTo || seen[e] {
			continue // unresolved names stay visible in the parser diagnostics
		}
		seen[e] = true
		refs = append(refs, e)
	}
	if len(refs) > 0 {
		if err := tx.CreateInBatches(&refs, insertBatch).Error; err != nil {
			return 0, fmt.Errorf("firemon: create references: %w", err)
		}
	}
	return snap.ID, nil
}

func nonNilSlice[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// structurallyComplete distinguishes unparsed syntax from conditions that
// Firemon preserves in the model for conservative per-traffic evaluation.
func structurallyComplete(cfg *fm.Config) bool {
	for _, d := range cfg.Diagnostics {
		if cfg.Vendor == fm.VendorHillstone && (d.Reason == "invalid address" ||
			d.Reason == "unsupported periodic schedule" ||
			strings.HasPrefix(d.Reason, "incomplete rule, ignored by the device: ")) {
			continue
		}
		return false
	}
	return true
}

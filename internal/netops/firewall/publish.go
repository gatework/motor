package firewall

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	fm "github.com/gatework/firemon"
)

const insertBatch = 1000

// publication is a configuration to turn into a snapshot.
type publication struct {
	inst       Instance
	text       string
	complete   bool
	origin     Origin
	capturedAt *time.Time
}

// publish parses the configuration, archives the graph by revision and
// records the snapshot with its projected objects. A complete graph, or
// any live capture, becomes the instance's current snapshot; an
// incomplete offline import is archived only, so it never replaces a
// trustworthy configuration silently.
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
		return 0, fmt.Errorf("firewall: archive snapshot: %w", err)
	}
	complete := p.complete && structurallyComplete(fw.Config())
	current := complete || p.origin == OriginCapture
	var id int64
	err = r.svc.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var lock Instance
		if err := tx.Select("id", "current_snapshot_id").Clauses(clause.Locking{Strength: "UPDATE"}).Take(&lock, p.inst.ID).Error; err != nil {
			return notFound(err, ErrInstanceNotFound, "lock snapshot owner")
		}
		var existing Snapshot
		err := tx.Select("id").Take(&existing, "instance_id = ? AND revision = ?", p.inst.ID, revision).Error
		switch {
		case err == nil:
			id = existing.ID
		case errors.Is(err, gorm.ErrRecordNotFound):
			if id, err = insertSnapshot(tx, p, fw, revision, proj, complete); err != nil {
				return err
			}
		default:
			return fmt.Errorf("firewall: find snapshot: %w", err)
		}
		if !current || lock.CurrentSnapshotID != nil && *lock.CurrentSnapshotID == id {
			return nil
		}
		older, err := predatesCurrent(tx, lock.CurrentSnapshotID, p.capturedAt)
		if err != nil || older {
			return err
		}
		res := tx.Model(&Instance{}).Where("id = ?", p.inst.ID).Update("current_snapshot_id", id)
		if res.Error != nil {
			return fmt.Errorf("firewall: set current snapshot: %w", res.Error)
		}
		if res.RowsAffected == 0 {
			return ErrInstanceNotFound
		}
		return nil
	})
	return id, err
}

func predatesCurrent(tx *gorm.DB, currentID *int64, capturedAt *time.Time) (bool, error) {
	if currentID == nil || capturedAt == nil {
		return false, nil
	}
	var previous Snapshot
	if err := tx.Select("created_at", "captured_at").Take(&previous, *currentID).Error; err != nil {
		return false, fmt.Errorf("firewall: load current snapshot time: %w", err)
	}
	observed := previous.CreatedAt
	if previous.CapturedAt != nil {
		observed = *previous.CapturedAt
	}
	return capturedAt.Before(observed), nil
}

func insertSnapshot(tx *gorm.DB, p publication, fw *fm.Firewall, revision string, proj projection, complete bool) (int64, error) {
	cfg := fw.Config()
	snap := Snapshot{
		InstanceID: p.inst.ID, Revision: revision, Origin: p.origin, Vendor: p.inst.Vendor, Context: p.inst.Context,
		Software: cfg.Version, ParserVersion: fmt.Sprintf("firemon/v0.4.0-model%d", fm.ModelVersion), SemanticDigest: fw.Fingerprint(),
		SourceDigest: digest([]byte(p.text)), SourceBytes: len(p.text), Complete: complete,
		DiagnosticCount: proj.diagnosticCount, Diagnostics: mustJSON(nonNilSlice(proj.diagnostics)),
		ObjectCounts: mustJSON(proj.counts), Networks: proj.networks, ZoneNetworks: mustJSON(proj.zoneNetworks),
		CapturedAt: p.capturedAt,
	}
	if err := tx.Create(&snap).Error; err != nil {
		return 0, fmt.Errorf("firewall: create snapshot: %w", err)
	}
	if len(proj.objects) == 0 {
		return snap.ID, nil
	}
	for i := range proj.objects {
		proj.objects[i].SnapshotID = snap.ID
	}
	if err := tx.CreateInBatches(&proj.objects, insertBatch).Error; err != nil {
		return 0, fmt.Errorf("firewall: create objects: %w", err)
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
			return 0, fmt.Errorf("firewall: create references: %w", err)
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

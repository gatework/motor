package firewall

import (
	"context"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"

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
	fw, err := parseConfig(ctx, p.inst, p.text, p.complete, p.capturedAt, r.svc.cfg.MaxConfigBytes)
	if err != nil {
		return 0, err
	}
	proj, err := project(fw)
	if err != nil {
		return 0, err
	}
	revision, err := r.store.Archive(ctx, fw)
	if err != nil {
		return 0, fmt.Errorf("firewall: archive snapshot: %w", err)
	}
	current := fw.Complete() || p.origin == OriginCapture
	var id int64
	err = r.svc.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var existing Snapshot
		err := tx.Select("id").Take(&existing, "instance_id = ? AND revision = ?", p.inst.ID, revision).Error
		switch {
		case err == nil:
			id = existing.ID
		case errors.Is(err, gorm.ErrRecordNotFound):
			if id, err = insertSnapshot(tx, p, fw, revision, proj); err != nil {
				return err
			}
		default:
			return fmt.Errorf("firewall: find snapshot: %w", err)
		}
		if !current {
			return nil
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

func insertSnapshot(tx *gorm.DB, p publication, fw *fm.Firewall, revision string, proj projection) (int64, error) {
	meta := fw.Metadata()
	snap := Snapshot{
		InstanceID: p.inst.ID, Revision: revision, Origin: p.origin, Vendor: meta.Vendor, Context: meta.Context,
		Software: meta.Software, ParserVersion: meta.ParserVersion, SemanticDigest: fw.SemanticDigest(),
		SourceDigest: meta.SourceDigest, SourceBytes: len(p.text), Complete: fw.Complete(),
		DiagnosticCount: fw.DiagnosticCount(), Diagnostics: mustJSON(nonNilSlice(proj.diagnostics)),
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

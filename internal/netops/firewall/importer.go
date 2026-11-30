package firewall

import (
	"context"
	"fmt"
	"time"

	"github.com/hibiken/asynq"

	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/page"
)

// ImportInput is a configuration uploaded in place of a capture. Complete
// asserts the text is the whole configuration.
type ImportInput struct {
	RequestKey string     `json:"requestKey" binding:"required,uuid"`
	Text       string     `json:"text" binding:"required"`
	Filename   string     `json:"filename" binding:"max=255"`
	Complete   bool       `json:"complete"`
	CapturedAt *time.Time `json:"capturedAt"`
}

// CreateImport queues an uploaded configuration for parsing. Repeating a
// request with the same key and content returns the first import.
func (s *Service) CreateImport(ctx context.Context, actor, instanceID int64, in ImportInput) (Import, error) {
	if len(in.Text) > s.cfg.MaxConfigBytes {
		return Import{}, ErrConfigTooLarge
	}
	inst, err := s.instance(ctx, s.db, instanceID)
	if err != nil {
		return Import{}, err
	}
	if inst.ArchivedAt != nil {
		return Import{}, ErrArchived
	}
	hash := hashOf(struct {
		Instance int64
		In       ImportInput
	}{instanceID, in})
	if p, err := prior[Import](ctx, s.db, actor, in.RequestKey, hash); err != nil || p != nil {
		return deref(p), err
	}
	imp := Import{
		InstanceID: instanceID, Status: JobQueued, RequestKey: in.RequestKey, PayloadHash: hash,
		Filename: in.Filename, Complete: in.Complete, CapturedAt: in.CapturedAt, Source: in.Text,
		SourceBytes: len(in.Text), CreatedBy: actor,
	}
	if err := s.db.WithContext(ctx).Create(&imp).Error; err != nil {
		return Import{}, writeError(err, ErrKeyReused, ErrInstanceNotFound, "create import")
	}
	if err := s.enqueue(ctx, importTask(imp.ID)); err != nil {
		return Import{}, err
	}
	imp.Source = ""
	return imp, nil
}

// Imports returns one page of an instance's imports, newest first.
func (s *Service) Imports(ctx context.Context, instanceID int64, q page.Query) (page.Result[Import], error) {
	res, err := database.Paginate[Import](s.db.WithContext(ctx).Model(&Import{}).Omit("source").
		Where("instance_id = ?", instanceID).Order("id DESC"), q)
	if err != nil {
		return page.Result[Import]{}, fmt.Errorf("firewall: list imports: %w", err)
	}
	return res, nil
}

// Import returns one import without its text.
func (s *Service) Import(ctx context.Context, id int64) (Import, error) {
	var imp Import
	if err := s.db.WithContext(ctx).Omit("source").Take(&imp, id).Error; err != nil {
		return Import{}, notFound(err, ErrImportNotFound, "load import")
	}
	return imp, nil
}

// CancelImport cancels a queued import or interrupts a running one.
func (s *Service) CancelImport(ctx context.Context, id int64) error {
	if _, err := s.Import(ctx, id); err != nil {
		return err
	}
	if err := s.cancelJob(ctx, &Import{}, id, importTask(id).taskID); err != nil {
		return err
	}
	// The text is not needed once the import cannot run.
	return s.clearSource(ctx, id)
}

func (s *Service) clearSource(ctx context.Context, id int64) error {
	err := s.db.WithContext(ctx).Model(&Import{}).Where("id = ? AND status IN ?", id, []JobStatus{JobCancelled}).
		Update("source", "").Error
	if err != nil {
		return fmt.Errorf("firewall: clear import %d: %w", id, err)
	}
	return nil
}

func (r *Runner) importTask(ctx context.Context, t *asynq.Task) error {
	id, err := decode(t)
	if err != nil {
		return err
	}
	ok, err := r.claimJob(ctx, &Import{}, id)
	if err != nil || !ok {
		return err
	}
	snapshotID, runErr := r.runImport(ctx, id)
	set := map[string]any{"source": ""}
	if runErr == nil {
		set["snapshot_id"] = snapshotID
	}
	return r.finishJob(ctx, &Import{}, id, runErr, set)
}

func (r *Runner) runImport(ctx context.Context, id int64) (int64, error) {
	var imp Import
	if err := r.svc.db.WithContext(ctx).Take(&imp, id).Error; err != nil {
		return 0, notFound(err, ErrImportNotFound, "load import")
	}
	inst, err := r.svc.instance(ctx, r.svc.db, imp.InstanceID)
	if err != nil {
		return 0, err
	}
	return r.publish(ctx, publication{
		inst: inst, text: imp.Source, complete: imp.Complete, origin: OriginImport, capturedAt: imp.CapturedAt,
	})
}

func deref[T any](p *T) T {
	if p == nil {
		var zero T
		return zero
	}
	return *p
}

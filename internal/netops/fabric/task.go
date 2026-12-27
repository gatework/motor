package fabric

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/hibiken/asynq"
	"gorm.io/gorm"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/platform/task"
)

// Task types.
const (
	TypeCollect  = "fabric:collect"  // collect one fabric_collections row
	TypeChange   = "fabric:change"   // execute one fabric_changes row
	TypeSchedule = "fabric:schedule" // apply membership rules, queue due collections
	TypeRecover  = "fabric:recover"  // settle work whose worker vanished, prune history
)

const (
	keepAssessments = 100
	keepCollections = 30 * 24 * time.Hour
	requeueAfter    = time.Minute
	giveUpQueued    = time.Hour
)

// Leaser grants device leases and fabric locks. *access.Leases implements it.
type Leaser interface {
	Acquire(ctx context.Context, deviceID int64, holder string, ttl time.Duration) error
	Release(ctx context.Context, deviceID int64, holder string, outcome access.Outcome, reason string) error
	ReleaseWithResult(ctx context.Context, deviceID int64, holder string, outcome access.Outcome, reason string, record func(*gorm.DB) error) error
	LockFabric(ctx context.Context, fabricID int64, holder string, ttl time.Duration) error
	UnlockFabric(ctx context.Context, fabricID int64, holder string) error
}

// Runner executes fabric tasks in the worker.
type Runner struct {
	svc    *Service
	leases Leaser
	dial   Dialer
	log    *slog.Logger
}

// NewRunner returns the task runner. dial opens device sessions.
func NewRunner(svc *Service, leases Leaser, dial Dialer, log *slog.Logger) *Runner {
	return &Runner{svc: svc, leases: leases, dial: dial, log: log}
}

// Register mounts the task handlers.
func (r *Runner) Register(mux *asynq.ServeMux) {
	mux.HandleFunc(TypeCollect, r.collect)
	mux.HandleFunc(TypeChange, r.change)
	mux.HandleFunc(TypeSchedule, r.schedule)
	mux.HandleFunc(TypeRecover, r.recover)
}

// Schedule returns the periodic entries: the collection schedule and
// recovery, each every minute.
func (r *Runner) Schedule() []*asynq.PeriodicTaskConfig {
	return []*asynq.PeriodicTaskConfig{
		task.Maintenance(TypeSchedule, "1m", 50*time.Second),
		task.Maintenance(TypeRecover, "1m", 50*time.Second),
	}
}

type idPayload struct {
	ID int64 `json:"id"`
}

func (s *Service) enqueue(ctx context.Context, typ string, id int64, opts ...asynq.Option) error {
	b, err := json.Marshal(idPayload{ID: id})
	if err != nil {
		return fmt.Errorf("fabric: encode task %q: %w", typ, err)
	}
	if _, err := s.tasks.EnqueueContext(ctx, asynq.NewTask(typ, b), opts...); err != nil && !errors.Is(err, asynq.ErrTaskIDConflict) {
		return fmt.Errorf("fabric: enqueue task %q for row %d: %w", typ, id, err)
	}
	return nil
}

// schedule applies the membership rules, then queues a collection for
// every enabled fabric whose configuration or runtime evidence is due.
func (r *Runner) schedule(ctx context.Context, _ *asynq.Task) error {
	if err := r.svc.ApplyRules(ctx); err != nil {
		return err
	}
	var fabrics []Fabric
	if err := r.svc.db.WithContext(ctx).Where("collection_enabled").Order("id").Find(&fabrics).Error; err != nil {
		return fmt.Errorf("fabric: scheduled fabrics: %w", err)
	}
	for _, f := range fabrics {
		mode, err := r.svc.dueMode(ctx, f)
		if err != nil {
			return err
		}
		if mode == "" {
			continue
		}
		_, err = r.svc.queueCollection(ctx, f.ID, mode, TriggerScheduled, nil, nil)
		if err != nil && !errors.Is(err, ErrCollectionRunning) && !errors.Is(err, ErrNoMembers) {
			r.log.ErrorContext(ctx, "fabric scheduled collection not queued", slog.Int64("fabric_id", f.ID), slog.Any("error", err))
		}
	}
	return nil
}

// dueMode returns the collection a fabric needs now, or "".
func (s *Service) dueMode(ctx context.Context, f Fabric) (Mode, error) {
	last := func(modes ...Mode) (*time.Time, error) {
		var at []time.Time
		err := s.db.WithContext(ctx).Model(&Collection{}).Where("fabric_id = ? AND mode IN ?", f.ID, modes).
			Order("created_at DESC").Limit(1).Pluck("created_at", &at).Error
		if err != nil {
			return nil, fmt.Errorf("fabric: last collection %d: %w", f.ID, err)
		}
		if len(at) == 0 {
			return nil, nil //nolint:nilnil // a fabric never collected has no last collection
		}
		return &at[0], nil
	}
	now := s.now()
	cfg, err := last(ModeAll, ModeConfiguration)
	if err != nil {
		return "", err
	}
	if cfg == nil || now.Sub(*cfg) >= time.Duration(f.ConfigMinutes)*time.Minute {
		return ModeAll, nil
	}
	rt, err := last(ModeAll, ModeRuntime)
	if err != nil {
		return "", err
	}
	if rt == nil || now.Sub(*rt) >= time.Duration(f.RuntimeMinutes)*time.Minute {
		return ModeRuntime, nil
	}
	return "", nil
}

// recover settles collections and changes left behind by a vanished
// worker, re-enqueues queued work whose task was lost and prunes history.
func (r *Runner) recover(ctx context.Context, _ *asynq.Task) error {
	if err := r.recoverCollections(ctx); err != nil {
		return err
	}
	if err := r.recoverChanges(ctx); err != nil {
		return err
	}
	if err := r.svc.recoverRefreshes(ctx); err != nil {
		return err
	}
	return r.svc.prune(ctx)
}

func (r *Runner) recoverCollections(ctx context.Context) error {
	now := r.svc.now()
	var active []Collection
	if err := r.svc.db.WithContext(ctx).Where("status IN ?", []CollectionStatus{CollectionQueued, CollectionRunning}).
		Find(&active).Error; err != nil {
		return fmt.Errorf("fabric: active collections: %w", err)
	}
	for _, c := range active {
		switch {
		case c.Status == CollectionRunning && c.StartedAt != nil && now.Sub(*c.StartedAt) > r.svc.collectionBudget(c.TargetCount)+time.Minute:
			r.settleCollection(ctx, c.ID, "worker_lost")
		case c.Status == CollectionQueued && now.Sub(c.CreatedAt) > giveUpQueued:
			r.settleCollection(ctx, c.ID, "fabric_busy")
		case c.Status == CollectionQueued && now.Sub(c.CreatedAt) > requeueAfter:
			if err := r.svc.enqueueCollection(ctx, c); err != nil {
				return err
			}
		}
	}
	return nil
}

// prune keeps the newest assessments of every fabric and drops old
// finished collections.
func (s *Service) prune(ctx context.Context) error {
	db := s.db.WithContext(ctx)
	if err := db.Exec(`DELETE FROM fabric_assessments WHERE id IN (
    SELECT id FROM (SELECT id, row_number() OVER (PARTITION BY fabric_id ORDER BY id DESC) AS n FROM fabric_assessments) r
    WHERE r.n > ?)`, keepAssessments).Error; err != nil {
		return fmt.Errorf("fabric: prune assessments: %w", err)
	}
	if err := db.Where("finished_at < ?", s.now().Add(-keepCollections)).Delete(&Collection{}).Error; err != nil {
		return fmt.Errorf("fabric: prune collections: %w", err)
	}
	return nil
}

func (r *Runner) unlock(ctx context.Context, fabricID int64, holder string) {
	if err := r.leases.UnlockFabric(ctx, fabricID, holder); err != nil {
		r.log.ErrorContext(ctx, "fabric unlock failed", slog.Int64("fabric_id", fabricID), slog.Any("error", err))
	}
}

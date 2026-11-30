package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/hibiken/asynq"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/task"
)

// Task types.
const (
	TypeImport   = "firewall:import"   // parse an uploaded configuration
	TypeCollect  = "firewall:collect"  // log in to, or capture from, one firewall
	TypeAnalyze  = "firewall:analyze"  // evaluate an access request
	TypeDesign   = "firewall:design"   // design a policy change from an analysis
	TypeRecover  = "firewall:recover"  // settle work whose worker vanished
	TypeDiscover = "firewall:discover" // record the inventory's firewalls as appliances
)

// collectRetries bounds retries of a read-only collection whose device was
// busy or unreachable.
const collectRetries = 2

// staleAfter is how long past its timeout a running row may stay before
// the recovery task decides its worker is gone.
const staleAfter = 2 * time.Minute

// Resolver checks that a device is ready for a read-only session.
// *access.Connections implements it.
type Resolver interface {
	Resolve(ctx context.Context, deviceID int64, mode access.Mode) (access.Target, error)
}

// Leaser grants device leases. *access.Leases implements it.
type Leaser interface {
	Acquire(ctx context.Context, deviceID int64, holder string, ttl time.Duration) error
	Release(ctx context.Context, deviceID int64, holder string, outcome access.Outcome, reason string) error
}

// Session reads a connected device.
type Session interface {
	// RunningConfig returns the running configuration text.
	RunningConfig(ctx context.Context) (string, error)
	// Prompt is the device prompt, which shows the HA role on most HA
	// members.
	Prompt() string
	// ReadCommand runs a read-only command and returns its output.
	ReadCommand(ctx context.Context, cmd string) (string, error)
	Close() error
}

// Dialer opens a session to a resolved target.
type Dialer func(ctx context.Context, t access.Target) (Session, error)

// ConnectorDialer opens real device sessions through net-connector.
func ConnectorDialer() Dialer {
	return func(ctx context.Context, t access.Target) (Session, error) {
		d, err := access.Open(ctx, t)
		if err != nil {
			return nil, err // a nil interface, not a nil session in one
		}
		return deviceSession{d: d}, nil
	}
}

// deviceSession adapts a net-connector device to Session.
type deviceSession struct{ d *access.Session }

func (s deviceSession) RunningConfig(ctx context.Context) (string, error) {
	return s.d.Config(ctx)
}

func (s deviceSession) Prompt() string { return s.d.Prompt() }

func (s deviceSession) ReadCommand(ctx context.Context, cmd string) (string, error) {
	return s.d.ReadCommand(ctx, cmd)
}

func (s deviceSession) Close() error { return s.d.Close() }

// Runner executes firewall tasks in the worker.
type Runner struct {
	svc      *Service
	store    *snapshotArchive
	resolver Resolver
	leases   Leaser
	dial     Dialer
	log      *slog.Logger
}

// NewRunner returns the task runner. It opens the snapshot directory.
func NewRunner(svc *Service, resolver Resolver, leases Leaser, dial Dialer, log *slog.Logger) (*Runner, error) {
	if svc.cfg.SnapshotDir == "" {
		return nil, errors.New("firewall: snapshot directory is not configured")
	}
	store, err := openArchive(svc.cfg.SnapshotDir, svc.cfg.MaxConfigBytes)
	if err != nil {
		return nil, fmt.Errorf("firewall: open snapshot directory: %w", err)
	}
	return &Runner{svc: svc, store: store, resolver: resolver, leases: leases, dial: dial, log: log}, nil
}

// Register mounts the task handlers.
func (r *Runner) Register(mux *asynq.ServeMux) {
	mux.HandleFunc(TypeImport, r.importTask)
	mux.HandleFunc(TypeCollect, r.collectTask)
	mux.HandleFunc(TypeAnalyze, r.analyzeTask)
	mux.HandleFunc(TypeDesign, r.designTask)
	mux.HandleFunc(typeLifecycle, r.lifecycleTask)
	mux.HandleFunc(TypeRecover, r.recover)
	mux.HandleFunc(TypeDiscover, r.discoverTask)
}

// Schedule returns the periodic entries: recovery, and discovery of the
// firewalls the device inventory holds.
func (r *Runner) Schedule() []*asynq.PeriodicTaskConfig {
	return []*asynq.PeriodicTaskConfig{{
		Cronspec: "@every 1m",
		Task:     asynq.NewTask(TypeRecover, nil),
		Opts:     []asynq.Option{asynq.Queue(task.QueueLow), asynq.MaxRetry(0), asynq.Unique(50 * time.Second)},
	}, {
		Cronspec: "@every 5m",
		Task:     asynq.NewTask(TypeDiscover, nil),
		Opts:     []asynq.Option{asynq.Queue(task.QueueLow), asynq.MaxRetry(0), asynq.Unique(4 * time.Minute)},
	}}
}

// discoverTask records the inventory's firewalls as appliances.
func (r *Runner) discoverTask(ctx context.Context, _ *asynq.Task) error {
	res, err := r.svc.Discover(ctx)
	if err != nil {
		return err
	}
	if res.Added+res.Removed > 0 {
		r.log.InfoContext(ctx, "firewall discovery", slog.Int("added", res.Added), slog.Int("updated", res.Updated), slog.Int("removed", res.Removed))
	}
	return nil
}

func decode(t *asynq.Task) (int64, error) {
	var p taskPayload
	if err := json.Unmarshal(t.Payload(), &p); err != nil || p.ID <= 0 {
		return 0, fmt.Errorf("firewall: decode %s payload: %w", t.Type(), asynq.SkipRetry)
	}
	return p.ID, nil
}

// claimJob moves a queued import, analysis or draft to running. Losing
// the claim means another delivery handled or cancelled it.
func (r *Runner) claimJob(ctx context.Context, model any, id int64) (bool, error) {
	res := r.svc.db.WithContext(ctx).Model(model).Where("id = ? AND status = ?", id, JobQueued).
		Updates(map[string]any{"status": JobRunning, "started_at": r.svc.now()})
	if res.Error != nil {
		return false, fmt.Errorf("firewall: claim %T %d: %w", model, id, res.Error)
	}
	return res.RowsAffected == 1, nil
}

// finishJob records a job's outcome. A cancelled context or a cancelling
// row ends as cancelled; any other error as failed with its code.
func (r *Runner) finishJob(ctx context.Context, model any, id int64, runErr error, set map[string]any) error {
	cancelled := errors.Is(runErr, context.Canceled)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if set == nil {
		set = map[string]any{}
	}
	set["finished_at"] = r.svc.now()
	db := r.svc.db.WithContext(ctx).Model(model).Where("id = ?", id)
	switch {
	case cancelled:
		set["status"], set["error_code"] = JobCancelled, "cancelled"
	case runErr != nil:
		set["status"], set["error_code"] = JobFailed, errorCode(runErr)
	default:
		set["status"], set["error_code"] = JobSucceeded, ""
	}
	// A cancellation requested while the job ran wins over its result.
	if err := db.Where("status = ?", JobRunning).Updates(set).Error; err != nil {
		return fmt.Errorf("firewall: finish %T %d: %w", model, id, err)
	}
	err := r.svc.db.WithContext(ctx).Model(model).Where("id = ? AND status = ?", id, JobCancelling).
		Updates(map[string]any{"status": JobCancelled, "error_code": "cancelled", "finished_at": r.svc.now()}).Error
	if err != nil {
		return fmt.Errorf("firewall: settle cancelled %T %d: %w", model, id, err)
	}
	if runErr != nil && !cancelled && errorCode(runErr) == "internal" {
		r.log.ErrorContext(ctx, "firewall task failed", slog.String("model", fmt.Sprintf("%T", model)),
			slog.Int64("id", id), slog.Any("error", runErr))
	}
	return nil
}

// errorCode is the stable, safe code recorded for a failure.
func errorCode(err error) string {
	if e, ok := apperr.As(err); ok {
		return e.Reason
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	return "internal"
}

// recover settles rows left running by a worker that vanished and
// re-enqueues queued rows whose task never reached Redis.
func (r *Runner) recover(ctx context.Context, _ *asynq.Task) error {
	now := r.svc.now()
	jobDeadline := now.Add(-(r.svc.cfg.AnalysisTimeout + staleAfter))
	for _, model := range []any{&Import{}, &Analysis{}, &Draft{}, &LifecycleJob{}} {
		err := r.svc.db.WithContext(ctx).Model(model).
			Where("status IN ? AND started_at < ?", []JobStatus{JobRunning, JobCancelling}, jobDeadline).
			Updates(map[string]any{"status": JobFailed, "error_code": "worker_lost", "finished_at": now}).Error
		if err != nil {
			return fmt.Errorf("firewall: recover %T: %w", model, err)
		}
	}
	if err := r.recoverTargets(ctx, now); err != nil {
		return err
	}
	return r.requeue(ctx, now.Add(-time.Minute))
}

func (r *Runner) recoverTargets(ctx context.Context, now time.Time) error {
	var stale []CollectionTarget
	if err := r.svc.db.WithContext(ctx).Where("status = ? AND started_at < ?", TargetRunning,
		now.Add(-(r.svc.cfg.CollectTimeout + staleAfter))).Find(&stale).Error; err != nil {
		return fmt.Errorf("firewall: stale targets: %w", err)
	}
	for _, t := range stale {
		if err := r.finishTarget(ctx, t, TargetFailed, "worker_lost", nil); err != nil {
			return err
		}
	}
	return nil
}

func (r *Runner) requeue(ctx context.Context, before time.Time) error {
	db := r.svc.db.WithContext(ctx)
	var ids []int64
	if err := db.Model(&Import{}).Where("status = ? AND created_at < ?", JobQueued, before).Pluck("id", &ids).Error; err != nil {
		return fmt.Errorf("firewall: queued imports: %w", err)
	}
	specs := make([]enqueueSpec, 0, len(ids))
	for _, id := range ids {
		specs = append(specs, importTask(id))
	}
	ids = nil
	if err := db.Model(&Analysis{}).Where("status = ? AND created_at < ?", JobQueued, before).Pluck("id", &ids).Error; err != nil {
		return fmt.Errorf("firewall: queued analyses: %w", err)
	}
	for _, id := range ids {
		specs = append(specs, analysisTask(id))
	}
	ids = nil
	if err := db.Model(&LifecycleJob{}).Where("status = ? AND created_at < ?", JobQueued, before).Pluck("id", &ids).Error; err != nil {
		return fmt.Errorf("firewall: queued lifecycle jobs: %w", err)
	}
	for _, id := range ids {
		specs = append(specs, lifecycleTask(id))
	}
	var drafts []Draft
	if err := db.Select("id, version").Where("status = ? AND updated_at < ?", JobQueued, before).Find(&drafts).Error; err != nil {
		return fmt.Errorf("firewall: queued drafts: %w", err)
	}
	for _, d := range drafts {
		specs = append(specs, draftTask(d.ID, d.Version))
	}
	ids = nil
	if err := db.Model(&CollectionTarget{}).Where("status = ? AND collection_id IN (?)", TargetPending,
		db.Model(&Collection{}).Select("id").Where("NOT cancel_requested AND created_at < ?", before)).
		Pluck("id", &ids).Error; err != nil {
		return fmt.Errorf("firewall: pending targets: %w", err)
	}
	for _, id := range ids {
		specs = append(specs, collectTask(id))
	}
	for _, sp := range specs {
		if err := r.svc.enqueue(ctx, sp); err != nil {
			return err
		}
	}
	return nil
}

// timed applies the configured timeout to a task.
func (s *Service) timed(e enqueueSpec) enqueueSpec {
	switch e.typ {
	case TypeCollect:
		e.timeout = s.cfg.CollectTimeout + time.Minute
	default:
		e.timeout = s.cfg.AnalysisTimeout
	}
	return e
}

// cancelJob cancels a queued job at once and asks a running one to stop.
func (s *Service) cancelJob(ctx context.Context, model any, id int64, taskID string) error {
	db := s.db.WithContext(ctx)
	res := db.Model(model).Where("id = ? AND status = ?", id, JobQueued).
		Updates(map[string]any{"status": JobCancelled, "error_code": "cancelled", "finished_at": s.now()})
	if res.Error != nil {
		return fmt.Errorf("firewall: cancel %T %d: %w", model, id, res.Error)
	}
	if res.RowsAffected == 1 {
		return nil
	}
	res = db.Model(model).Where("id = ? AND status = ?", id, JobRunning).Update("status", JobCancelling)
	if res.Error != nil {
		return fmt.Errorf("firewall: cancel %T %d: %w", model, id, res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrNotCancellable
	}
	s.cancelTask(taskID)
	return nil
}

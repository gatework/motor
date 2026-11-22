package wireless

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"time"

	"github.com/hibiken/asynq"
	"gorm.io/gorm"

	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/wireless/vendors/h3c"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/task"
)

// Task types.
const (
	TypeCollect  = "wireless:collect"  // read one controller
	TypeSchedule = "wireless:schedule" // queue a collection of every active controller
	TypeRecover  = "wireless:recover"  // settle collections whose worker vanished
)

// collectRetries bounds redelivery of a collection whose controller was
// busy. Collection is read-only, so a retry cannot change a device.
const collectRetries = 2

// storeTimeout bounds writing a collection's results after the session.
const storeTimeout = 2 * time.Minute

// Resolver resolves a ready device for a session. *access.Connections
// implements it.
type Resolver interface {
	Resolve(ctx context.Context, deviceID int64, mode access.Mode) (access.Target, error)
}

// Leaser grants device leases. *access.Leases implements it.
type Leaser interface {
	Acquire(ctx context.Context, deviceID int64, holder string, ttl time.Duration) error
	Release(ctx context.Context, deviceID int64, holder string, outcome access.Outcome, reason string) error
}

// Runner executes wireless tasks in the worker.
type Runner struct {
	svc      *Service
	resolver Resolver
	leases   Leaser
	dial     Dialer
	log      *slog.Logger
}

// NewRunner returns the task runner. dial opens controller sessions; use
// ConnectorDialer outside tests.
func NewRunner(svc *Service, resolver Resolver, leases Leaser, dial Dialer, log *slog.Logger) *Runner {
	return &Runner{svc: svc, resolver: resolver, leases: leases, dial: dial, log: log}
}

// Register mounts the task handlers.
func (r *Runner) Register(mux *asynq.ServeMux) {
	mux.HandleFunc(TypeCollect, r.collect)
	mux.HandleFunc(TypeSchedule, r.schedule)
	mux.HandleFunc(TypeRecover, r.recover)
}

// Schedule returns the periodic entries: recovery always, and periodic
// collection when Config.Interval is set.
func (r *Runner) Schedule() []*asynq.PeriodicTaskConfig {
	out := []*asynq.PeriodicTaskConfig{{
		Cronspec: "@every 5m",
		Task:     asynq.NewTask(TypeRecover, nil),
		Opts:     []asynq.Option{asynq.Queue(task.QueueLow), asynq.MaxRetry(0), asynq.Unique(4 * time.Minute)},
	}}
	if iv := r.svc.cfg.Interval; iv > 0 {
		out = append(out, &asynq.PeriodicTaskConfig{
			Cronspec: "@every " + iv.String(),
			Task:     asynq.NewTask(TypeSchedule, nil),
			Opts:     []asynq.Option{asynq.Queue(task.QueueLow), asynq.MaxRetry(0), asynq.Unique(min(iv, time.Hour) / 2)},
		})
	}
	return out
}

// errBusy asks asynq to redeliver a collection whose controller was busy.
var errBusy = errors.New("wireless: controller busy, collection requeued")

func (r *Runner) collect(ctx context.Context, t *asynq.Task) error {
	var p collectPayload
	if err := json.Unmarshal(t.Payload(), &p); err != nil {
		return fmt.Errorf("wireless: decode collection: %w: %w", err, asynq.SkipRetry)
	}
	c, ok, err := r.claim(ctx, p.CollectionID)
	if err != nil || !ok {
		return err
	}
	o, code := r.read(ctx, c)
	if code == "device_busy" && retriesLeft(ctx) {
		return r.requeue(ctx, c.ID)
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeTimeout)
	defer cancel()
	if code != "" {
		r.fail(sctx, c.ID, code)
		return nil
	}
	if err := r.svc.store(sctx, c, o); err != nil {
		r.log.ErrorContext(sctx, "wireless collection not stored", slog.Int64("collection_id", c.ID), slog.Any("error", err))
		r.fail(sctx, c.ID, "store_failed")
	}
	return nil
}

// claim moves a queued collection to running.
func (r *Runner) claim(ctx context.Context, id int64) (Collection, bool, error) {
	db := r.svc.db.WithContext(ctx)
	res := db.Model(&Collection{}).Where("id = ? AND status = ?", id, CollectionQueued).
		Updates(map[string]any{"status": CollectionRunning, "started_at": r.svc.now()})
	if res.Error != nil {
		return Collection{}, false, fmt.Errorf("wireless: claim collection %d: %w", id, res.Error)
	}
	if res.RowsAffected == 0 {
		return Collection{}, false, nil // already claimed, finished or gone
	}
	var c Collection
	if err := db.Take(&c, id).Error; err != nil {
		return Collection{}, false, fmt.Errorf("wireless: load collection %d: %w", id, err)
	}
	return c, true, nil
}

// read collects the controller under a read lease. It returns the decoded
// evidence, or the code of the failure that prevented reading.
func (r *Runner) read(ctx context.Context, c Collection) (observed, string) {
	target, err := r.resolver.Resolve(ctx, c.ControllerID, access.ModeRead)
	if err != nil {
		return observed{}, "device_not_ready"
	}
	if target.Device.Type != ControllerType {
		return observed{}, "not_a_controller"
	}
	if target.Profile != h3c.Platform {
		return unsupportedCollection(c.Dimensions, r.svc.now()), ""
	}
	holder := "wireless.collection:" + strconv.FormatInt(c.ID, 10)
	if err := r.leases.Acquire(ctx, c.ControllerID, holder, r.svc.cfg.CollectTimeout+5*time.Minute); err != nil {
		if errors.Is(err, access.ErrQuarantined) {
			return observed{}, "device_quarantined"
		}
		return observed{}, "device_busy"
	}
	o := r.snapshot(ctx, c, target)
	// Collection only reads, so the device is in a known state whatever
	// happened to the session.
	if rerr := r.leases.Release(ctx, c.ControllerID, holder, access.OutcomeKnown, ""); rerr != nil {
		r.log.WarnContext(ctx, "wireless lease release failed", slog.Int64("collection_id", c.ID), slog.Any("error", rerr))
	}
	return o, ""
}

func (r *Runner) snapshot(ctx context.Context, c Collection, target access.Target) observed {
	cfg := r.svc.cfg
	target.Config.CommandTimeout = max(target.Config.CommandTimeout, cfg.CommandTimeout)
	target.Config.MaxOutputBytes = max(target.Config.MaxOutputBytes, int(cfg.MaxOutputBytes))
	session, err := r.dial(ctx, target)
	if err != nil {
		return failedCollection(c.Dimensions, r.svc.now(), string(failure.Primary(err)))
	}
	prompt := session.Prompt()
	vendor := h3c.New(h3c.Options{})
	commands := vendor.CollectCommands(wirelessDimensions(c.Dimensions)...)
	raw, readErr := session.Collect(ctx, commands)
	closeErr := session.Close()
	if prompt == "" || !captureAtPrompt(raw, prompt) {
		return failedCollection(c.Dimensions, r.svc.now(), "controller_prompt_mismatch")
	}
	o := decodeCapture(ctx, vendor, raw, c.Dimensions, r.svc.now())
	if readErr != nil || closeErr != nil {
		o.sessionCode = string(failure.Primary(errors.Join(readErr, closeErr)))
	}
	if slices.Contains(c.Dimensions, DimLLDP) {
		read := apReader{target: target, prompt: prompt, username: cfg.APUsername, password: cfg.APPassword}
		o.collectNeighbors(ctx, c.APNames, read.read)
	}
	return o
}

// captureAtPrompt refuses data gathered under a different device prompt.
func captureAtPrompt(c capture.Capture, prompt string) bool {
	for _, answer := range c.Outputs {
		if answer.OK() && answer.Prompt != prompt {
			return false
		}
	}
	return true
}

func collectionWithStatus(dims []string, at time.Time, status evidence.Status, code string) observed {
	o := observed{at: at, sessionCode: code}
	for _, dim := range dims {
		o.results = append(o.results, DimensionResult{Dimension: dim, Status: string(status), Issues: []string{code}})
	}
	return o
}

func unsupportedCollection(dims []string, at time.Time) observed {
	return collectionWithStatus(dims, at, evidence.StatusUnsupported, "unsupported_platform")
}

func failedCollection(dims []string, at time.Time, code string) observed {
	return collectionWithStatus(dims, at, evidence.StatusFailed, code)
}

// requeue returns a busy collection to the queue and asks asynq to retry.
func (r *Runner) requeue(ctx context.Context, id int64) error {
	err := r.svc.db.WithContext(ctx).Model(&Collection{}).Where("id = ? AND status = ?", id, CollectionRunning).
		Updates(map[string]any{"status": CollectionQueued, "started_at": nil}).Error
	if err != nil {
		return fmt.Errorf("wireless: requeue collection %d: %w", id, err)
	}
	return errBusy
}

func (r *Runner) fail(ctx context.Context, id int64, code string) {
	if err := finish(r.svc.db.WithContext(ctx), id, CollectionFailed, code, nil, r.svc.now()); err != nil {
		r.log.ErrorContext(ctx, "wireless collection outcome not recorded", slog.Int64("collection_id", id), slog.Any("error", err))
	}
}

// schedule queues a collection of every active controller that has none
// queued or running.
func (r *Runner) schedule(ctx context.Context, _ *asynq.Task) error {
	controllers, err := r.svc.inventory.All(ctx, device.Filter{Type: ControllerType, Status: device.StatusActive})
	if err != nil {
		return fmt.Errorf("wireless: scheduled controllers: %w", err)
	}
	for _, d := range controllers {
		c := Collection{
			ControllerID: d.ID, Status: CollectionQueued, Trigger: TriggerScheduled,
			Dimensions: []string{DimAccessPoints, DimRadios, DimBSSes, DimClients}, APNames: []string{},
			Results: []DimensionResult{}, CreatedAt: r.svc.now(),
		}
		if err := r.svc.queue(ctx, &c); err != nil && !errors.Is(err, ErrCollectionActive) {
			return err
		}
	}
	return nil
}

// recover fails collections left running past their deadline and
// re-enqueues queued ones whose task never reached Redis.
func (r *Runner) recover(ctx context.Context, _ *asynq.Task) error {
	now := r.svc.now()
	db := r.svc.db.WithContext(ctx)
	err := db.Model(&Collection{}).
		Where("status = ? AND started_at < ?", CollectionRunning, now.Add(-(r.svc.cfg.CollectTimeout + 5*time.Minute))).
		Updates(map[string]any{"status": CollectionFailed, "error_code": "interrupted", "finished_at": now}).Error
	if err != nil {
		return fmt.Errorf("wireless: recover collections: %w", err)
	}
	var queued []int64
	if err := db.Model(&Collection{}).Where("status = ? AND created_at < ?", CollectionQueued, now.Add(-time.Minute)).
		Order("id").Pluck("id", &queued).Error; err != nil {
		return fmt.Errorf("wireless: queued collections: %w", err)
	}
	for _, id := range queued {
		if err := r.svc.enqueue(ctx, id); err != nil {
			return err
		}
	}
	return nil
}

func retriesLeft(ctx context.Context) bool {
	n, ok := asynq.GetRetryCount(ctx)
	limit, ok2 := asynq.GetMaxRetry(ctx)
	return ok && ok2 && n < limit
}

// jsonValue encodes v for a jsonb column in an Updates map.
func jsonValue(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		b = []byte("null")
	}
	return gorm.Expr("?::jsonb", string(b))
}

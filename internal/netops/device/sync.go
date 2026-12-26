package device

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/hibiken/asynq"
	"github.com/lib/pq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/task"
)

// TypeSync is the task that synchronises the inventory from Netdisco.
const TypeSync = "device:sync"

const (
	syncTimeout = 5 * time.Minute
	syncBatch   = 200
)

// Errors returned by synchronisation.
var (
	ErrSyncNotConfigured = apperr.New(apperr.KindUnavailable, "device.sync_not_configured", "未配置 Netdisco，无法同步设备")
	ErrSyncRunning       = apperr.New(apperr.KindConflict, "device.sync_running", "设备同步正在进行")
)

// Facts are what discovery knows about one device.
type Facts struct {
	IP               string
	Name             string
	Hostname         string
	Serial           string
	Vendor           string
	Model            string
	OS               string
	OSVersion        string
	Location         string
	Contact          string
	Description      string
	MAC              string
	Tags             []string
	FirstSeenAt      *time.Time
	LastDiscoveredAt *time.Time
}

// Discoverer reports the devices a discovery system knows.
type Discoverer interface {
	Configured() bool
	Fetch(ctx context.Context) ([]Facts, error)
}

// SyncView is the synchronisation state as the API shows it.
type SyncView struct {
	SyncState

	Configured bool `json:"configured"`
}

// Syncer requests and runs inventory synchronisation.
type Syncer struct {
	db         *gorm.DB
	tasks      Enqueuer
	source     Discoverer
	classifier Classifier
	log        *slog.Logger
}

// Enqueuer dispatches durable inventory requests to the worker queue.
type Enqueuer interface {
	EnqueueContext(ctx context.Context, job *asynq.Task, opts ...asynq.Option) (*asynq.TaskInfo, error)
}

// NewSyncer returns the syncer.
func NewSyncer(db *gorm.DB, tasks Enqueuer, source Discoverer, log *slog.Logger) *Syncer {
	return &Syncer{db: db, tasks: tasks, source: source, classifier: NewClassifier(), log: log}
}

// Status returns the current synchronisation state.
func (s *Syncer) Status(ctx context.Context) (SyncView, error) {
	var st SyncState
	if err := s.db.WithContext(ctx).Take(&st, 1).Error; err != nil {
		return SyncView{}, fmt.Errorf("device: sync state: %w", err)
	}
	return SyncView{SyncState: st, Configured: s.source.Configured()}, nil
}

// Request queues a synchronisation unless one is already queued or running.
func (s *Syncer) Request(ctx context.Context, actor int64) (SyncView, error) {
	if !s.source.Configured() {
		return SyncView{}, ErrSyncNotConfigured
	}
	now := time.Now()
	var st SyncState
	res := s.db.WithContext(ctx).Model(&st).Clauses(clause.Returning{}).
		Where("id = 1 AND status NOT IN ?", []SyncStatus{SyncQueued, SyncRunning}).
		Updates(map[string]any{
			"status": SyncQueued, "run_id": gorm.Expr("run_id + 1"),
			"requested_by": actor, "requested_at": now, "started_at": nil, "finished_at": nil,
			"imported": 0, "updated": 0, "total": 0, "message": "",
		})
	if res.Error != nil {
		return SyncView{}, fmt.Errorf("device: queue sync: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		return SyncView{}, ErrSyncRunning
	}
	if err := s.dispatch(ctx, st.RunID); err != nil {
		s.log.WarnContext(ctx, "device sync awaiting dispatch", slog.Int64("run_id", st.RunID), slog.Any("error", err))
	}
	return SyncView{SyncState: st, Configured: true}, nil
}

const typeSyncRecover = "device:recover"

// Schedule returns the periodic check for queued requests and expired workers.
func (s *Syncer) Schedule() *asynq.PeriodicTaskConfig {
	return &asynq.PeriodicTaskConfig{
		Cronspec: "@every 1m", Task: asynq.NewTask(typeSyncRecover, nil),
		Opts: []asynq.Option{asynq.Queue(task.QueueLow), asynq.Unique(50 * time.Second)},
	}
}

// Register mounts the sync task handler.
func (s *Syncer) Register(mux *asynq.ServeMux) {
	mux.HandleFunc(TypeSync, s.handle)
	mux.HandleFunc(typeSyncRecover, func(ctx context.Context, _ *asynq.Task) error { return s.Recover(ctx) })
}

// Recover settles expired workers and dispatches accepted requests lacking a live worker.
func (s *Syncer) Recover(ctx context.Context) error {
	err := s.db.WithContext(ctx).Model(&SyncState{}).
		Where("id = 1 AND status = ? AND started_at < ?", SyncRunning, time.Now().Add(-syncTimeout)).
		Updates(map[string]any{"status": SyncFailed, "finished_at": time.Now(), "message": "interrupted"}).Error
	if err != nil {
		return fmt.Errorf("device: recover sync: %w", err)
	}
	var queued []int64
	if err := s.db.WithContext(ctx).Model(&SyncState{}).Where("id = 1 AND status = ?", SyncQueued).Pluck("run_id", &queued).Error; err != nil {
		return fmt.Errorf("device: pending sync: %w", err)
	}
	if len(queued) == 0 {
		return nil
	}
	return s.dispatch(ctx, queued[0])
}

type syncPayload struct {
	RunID int64 `json:"runId"`
}

func (s *Syncer) dispatch(ctx context.Context, id int64) error {
	b, err := json.Marshal(syncPayload{RunID: id})
	if err != nil {
		return fmt.Errorf("device: encode sync: %w", err)
	}
	// Bound duplicate wakeups per minute. A task archived after a transient
	// database outage must not prevent later dispatch of the same request.
	taskID := fmt.Sprintf("device-sync-%d-%d", id, time.Now().Unix()/60)
	_, err = s.tasks.EnqueueContext(ctx, asynq.NewTask(TypeSync, b), asynq.Queue(task.QueueDefault), asynq.Timeout(syncTimeout), asynq.MaxRetry(0), asynq.TaskID(taskID))
	if err != nil && !errors.Is(err, asynq.ErrTaskIDConflict) {
		return fmt.Errorf("device: dispatch sync: %w", err)
	}
	return nil
}

func (s *Syncer) handle(ctx context.Context, t *asynq.Task) error {
	var p syncPayload
	if err := json.Unmarshal(t.Payload(), &p); err != nil || p.RunID < 1 {
		return fmt.Errorf("device: invalid sync payload: %w", asynq.SkipRetry)
	}
	return s.perform(ctx, p.RunID)
}

func (s *Syncer) perform(ctx context.Context, id int64) error {
	res := s.db.WithContext(ctx).Model(&SyncState{}).Where("id = 1 AND run_id = ? AND status = ?", id, SyncQueued).
		Updates(map[string]any{"status": SyncRunning, "started_at": time.Now(), "finished_at": nil, "message": ""})
	if res.Error != nil {
		return fmt.Errorf("device: claim sync: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		return nil // nothing queued: a duplicate delivery
	}
	err := s.run(ctx, id)
	if err != nil {
		reason := "internal_error"
		if ae, ok := apperr.As(err); ok {
			reason = ae.Reason
		} else if ctx.Err() != nil {
			reason = "timeout"
		}
		finishCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return errors.Join(err, finishSync(s.db.WithContext(finishCtx), id, SyncFailed, reason, nil))
	}
	return nil
}

type syncCounts struct{ imported, updated, total int }

func (s *Syncer) run(ctx context.Context, id int64) error {
	facts, err := s.source.Fetch(ctx)
	if err != nil {
		return err
	}
	var counts syncCounts
	counts.total = len(facts)
	syncedAt := time.Now()
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var st SyncState
		err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = 1 AND run_id = ? AND status = ?", id, SyncRunning).Take(&st).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("device: lock sync run: %w", err)
		}
		groups, err := loadGroups(tx)
		if err != nil {
			return err
		}
		for start := 0; start < len(facts); start += syncBatch {
			batch := facts[start:min(start+syncBatch, len(facts))]
			imported, err := s.upsert(tx, batch, groups, syncedAt)
			if err != nil {
				return err
			}
			counts.imported += imported
			counts.updated += len(batch) - imported
		}
		return finishSync(tx, id, SyncSucceeded, "", &counts)
	})
}

// upsert writes one batch and reports how many devices were new. Fields an
// operator pinned to "manual" are kept.
func (s *Syncer) upsert(tx *gorm.DB, batch []Facts, groups []Group, at time.Time) (int, error) {
	ips := make([]string, 0, len(batch))
	for _, f := range batch {
		ips = append(ips, f.IP)
	}
	var existing []Device
	if err := tx.Select("id, ip, name, serial, identity_generation, identity_conflict, version, group_id, group_source, role, type, classification_source").
		Where("ip IN ?", ips).Order("id").Clauses(clause.Locking{Strength: "UPDATE"}).Find(&existing).Error; err != nil {
		return 0, fmt.Errorf("device: load batch: %w", err)
	}
	byIP := make(map[string]Device, len(existing))
	for _, d := range existing {
		byIP[d.IP] = d
	}
	rows := make([]Device, 0, len(existing))
	fresh := make([]Device, 0, len(batch)-len(existing))
	for _, f := range batch {
		cur, ok := byIP[f.IP]
		if ok && (cur.IdentityConflict || cur.Serial != "" && f.Serial != "" && cur.Serial != f.Serial) {
			if err := markIdentityConflict(tx, cur, f.Serial); err != nil {
				return 0, err
			}
			continue
		}
		d := s.discovered(f, cur, groups, at)
		if ok {
			rows = append(rows, d)
		} else {
			fresh = append(fresh, d)
		}
	}
	if len(fresh) > 0 {
		res := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&fresh)
		if res.Error != nil {
			return 0, fmt.Errorf("device: insert batch: %w", res.Error)
		}
		if res.RowsAffected != int64(len(fresh)) {
			return 0, ErrConflict
		}
	}
	if len(rows) > 0 {
		if err := updateBatch(tx, rows); err != nil {
			return 0, err
		}
	}
	return len(fresh), nil
}

func (s *Syncer) discovered(f Facts, cur Device, groups []Group, at time.Time) Device {
	if f.Serial == "" {
		f.Serial = cur.Serial
	}
	d := Device{
		IP: f.IP, Name: f.Name, Hostname: f.Hostname, Serial: f.Serial, Vendor: f.Vendor,
		Model: f.Model, OS: f.OS, OSVersion: f.OSVersion, Location: f.Location, Contact: f.Contact,
		Description: f.Description, MAC: f.MAC, SourceTags: pq.StringArray(nonNil(f.Tags)),
		FirstSeenAt: f.FirstSeenAt, LastDiscoveredAt: f.LastDiscoveredAt, LastSyncedAt: &at,
		GroupSource: SourceAuto, ClassificationSource: SourceAuto, Status: StatusPending,
		Tags: pq.StringArray{}, Version: 1,
	}
	if cur.ID != 0 {
		d.Version = cur.Version
		d.GroupID, d.GroupSource = cur.GroupID, cur.GroupSource
		d.Role, d.Type, d.ClassificationSource = cur.Role, cur.Type, cur.ClassificationSource
	}
	if d.GroupSource == SourceAuto {
		d.GroupID = matchGroup(groups, identity(f), d.GroupID)
	}
	if d.ClassificationSource == SourceAuto {
		c := s.classifier.Classify(identity(f))
		d.Role, d.Type = c.Role, c.Type
	}
	return d
}

func updateBatch(tx *gorm.DB, rows []Device) error {
	update := clause.AssignmentColumns([]string{
		"name", "hostname", "serial", "vendor", "model", "os", "os_version", "location", "contact",
		"description", "mac", "source_tags", "first_seen_at", "last_discovered_at", "last_synced_at",
		"group_id", "role", "type", "updated_at",
	})
	update = append(update, clause.Assignment{Column: clause.Column{Name: "version"}, Value: gorm.Expr("devices.version + 1")})
	res := tx.Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "ip"}}, DoUpdates: update,
		Where: clause.Where{Exprs: []clause.Expression{gorm.Expr("devices.version = excluded.version")}},
	}).Create(&rows)
	if res.Error != nil {
		return fmt.Errorf("device: update batch: %w", res.Error)
	}
	if res.RowsAffected != int64(len(rows)) {
		return ErrConflict
	}
	return nil
}

func finishSync(db *gorm.DB, id int64, status SyncStatus, message string, counts *syncCounts) error {
	now := time.Now()
	update := map[string]any{"status": status, "finished_at": now, "message": message}
	if counts != nil {
		update["imported"], update["updated"], update["total"] = counts.imported, counts.updated, counts.total
		update["last_success_at"] = now
	}
	// An expired worker no longer owns the row; its failure is obsolete.
	if err := db.Model(&SyncState{}).Where("id = 1 AND run_id = ? AND status = ?", id, SyncRunning).Updates(update).Error; err != nil {
		return fmt.Errorf("device: finish sync: %w", err)
	}
	return nil
}

// identity is the name markers and classification match against.
func identity(f Facts) string {
	if f.Name != "" {
		return f.Name
	}
	return f.Serial
}

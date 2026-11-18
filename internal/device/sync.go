package device

import (
	"context"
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
	tasks      *asynq.Client
	source     Discoverer
	classifier Classifier
	log        *slog.Logger
}

// NewSyncer returns the syncer.
func NewSyncer(db *gorm.DB, tasks *asynq.Client, source Discoverer, log *slog.Logger) *Syncer {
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
	res := s.db.WithContext(ctx).Model(&SyncState{}).
		Where("id = 1 AND status NOT IN ?", []SyncStatus{SyncQueued, SyncRunning}).
		Updates(map[string]any{"status": SyncQueued, "requested_by": actor, "requested_at": now, "message": ""})
	if res.Error != nil {
		return SyncView{}, fmt.Errorf("device: queue sync: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		return SyncView{}, ErrSyncRunning
	}
	_, err := s.tasks.EnqueueContext(ctx, asynq.NewTask(TypeSync, nil),
		asynq.Queue(task.QueueDefault), asynq.Timeout(syncTimeout), asynq.MaxRetry(0),
		asynq.Unique(syncTimeout))
	if err != nil && !errors.Is(err, asynq.ErrDuplicateTask) {
		s.finish(ctx, SyncFailed, "enqueue_failed", nil)
		return SyncView{}, fmt.Errorf("device: enqueue sync: %w", err)
	}
	return s.Status(ctx)
}

// Register mounts the sync task handler.
func (s *Syncer) Register(mux *asynq.ServeMux) {
	mux.HandleFunc(TypeSync, s.handle)
}

// Recover fails a sync left running by a worker that died. The worker
// calls it on start, before it processes tasks.
func (s *Syncer) Recover(ctx context.Context) error {
	err := s.db.WithContext(ctx).Model(&SyncState{}).
		Where("id = 1 AND status = ? AND started_at < ?", SyncRunning, time.Now().Add(-syncTimeout)).
		Updates(map[string]any{"status": SyncFailed, "finished_at": time.Now(), "message": "interrupted"}).Error
	if err != nil {
		return fmt.Errorf("device: recover sync: %w", err)
	}
	return nil
}

func (s *Syncer) handle(ctx context.Context, _ *asynq.Task) error {
	res := s.db.WithContext(ctx).Model(&SyncState{}).Where("id = 1 AND status = ?", SyncQueued).
		Updates(map[string]any{"status": SyncRunning, "started_at": time.Now(), "finished_at": nil, "message": ""})
	if res.Error != nil {
		return fmt.Errorf("device: claim sync: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		return nil // nothing queued: a duplicate delivery
	}
	counts, err := s.run(ctx)
	if err != nil {
		reason := "internal_error"
		if ae, ok := apperr.As(err); ok {
			reason = ae.Reason
		} else if ctx.Err() != nil {
			reason = "timeout"
		}
		s.finish(ctx, SyncFailed, reason, nil)
		return err
	}
	s.finish(ctx, SyncSucceeded, "", &counts)
	return nil
}

type syncCounts struct{ imported, updated, total int }

func (s *Syncer) run(ctx context.Context) (syncCounts, error) {
	facts, err := s.source.Fetch(ctx)
	if err != nil {
		return syncCounts{}, err
	}
	var counts syncCounts
	counts.total = len(facts)
	syncedAt := time.Now()
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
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
		return nil
	})
	return counts, err
}

// upsert writes one batch and reports how many devices were new. Fields an
// operator pinned to "manual" are kept.
func (s *Syncer) upsert(tx *gorm.DB, batch []Facts, groups []Group, at time.Time) (int, error) {
	ips := make([]string, 0, len(batch))
	for _, f := range batch {
		ips = append(ips, f.IP)
	}
	var existing []Device
	if err := tx.Select("id, ip, name, group_id, group_source, role, type, classification_source").
		Where("ip IN ?", ips).Find(&existing).Error; err != nil {
		return 0, fmt.Errorf("device: load batch: %w", err)
	}
	byIP := make(map[string]Device, len(existing))
	for _, d := range existing {
		byIP[d.IP] = d
	}
	rows := make([]Device, 0, len(batch))
	for _, f := range batch {
		cur, ok := byIP[f.IP]
		d := Device{
			IP: f.IP, Name: f.Name, Hostname: f.Hostname, Serial: f.Serial, Vendor: f.Vendor,
			Model: f.Model, OS: f.OS, OSVersion: f.OSVersion, Location: f.Location, Contact: f.Contact,
			Description: f.Description, MAC: f.MAC, SourceTags: pq.StringArray(nonNil(f.Tags)),
			FirstSeenAt: f.FirstSeenAt, LastDiscoveredAt: f.LastDiscoveredAt, LastSyncedAt: &at,
			GroupSource: SourceAuto, ClassificationSource: SourceAuto, Status: StatusPending,
			Tags: pq.StringArray{}, Version: 1,
		}
		if ok {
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
		rows = append(rows, d)
	}
	update := clause.AssignmentColumns([]string{
		"name", "hostname", "serial", "vendor", "model", "os", "os_version", "location", "contact",
		"description", "mac", "source_tags", "first_seen_at", "last_discovered_at", "last_synced_at",
		"group_id", "role", "type", "updated_at",
	})
	update = append(update, clause.Assignment{Column: clause.Column{Name: "version"}, Value: gorm.Expr("devices.version + 1")})
	err := tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "ip"}}, DoUpdates: update}).Create(&rows).Error
	if err != nil {
		return 0, fmt.Errorf("device: upsert batch: %w", err)
	}
	return len(batch) - len(existing), nil
}

// finish records the outcome. It must persist even when the task context
// has ended, otherwise the UI would show a sync running forever.
func (s *Syncer) finish(ctx context.Context, status SyncStatus, message string, counts *syncCounts) {
	now := time.Now()
	update := map[string]any{"status": status, "finished_at": now, "message": message}
	if counts != nil {
		update["imported"], update["updated"], update["total"] = counts.imported, counts.updated, counts.total
		update["last_success_at"] = now
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := s.db.WithContext(ctx).Model(&SyncState{}).Where("id = 1").Updates(update).Error; err != nil {
		s.log.ErrorContext(ctx, "device sync outcome not recorded", slog.Any("error", err))
	}
}

// identity is the name markers and classification match against.
func identity(f Facts) string {
	if f.Name != "" {
		return f.Name
	}
	return f.Serial
}

package firemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/hibiken/asynq"
	"gorm.io/gorm"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/task"
)

// Config bounds Firemon work.
type Config struct {
	// SnapshotDir holds the immutable parsed graphs. Only the worker reads
	// and writes it.
	SnapshotDir string
	// MaxConfigBytes bounds an imported or captured configuration.
	MaxConfigBytes int
	// MaxRequestRows bounds the rows of one access request.
	MaxRequestRows int
	// MaxCollectionTargets bounds the instances of one collection.
	MaxCollectionTargets int
	// CollectTimeout bounds one device session.
	CollectTimeout time.Duration
	// AnalysisTimeout bounds one analysis or design task.
	AnalysisTimeout time.Duration
}

// Defaults.
const (
	DefaultMaxConfigBytes       = 16 << 20
	DefaultMaxRequestRows       = 1000
	DefaultMaxCollectionTargets = 100
	DefaultCollectTimeout       = 5 * time.Minute
	DefaultAnalysisTimeout      = 5 * time.Minute
)

func (c Config) withDefaults() Config {
	if c.MaxConfigBytes <= 0 {
		c.MaxConfigBytes = DefaultMaxConfigBytes
	}
	if c.MaxRequestRows <= 0 {
		c.MaxRequestRows = DefaultMaxRequestRows
	}
	if c.MaxCollectionTargets <= 0 {
		c.MaxCollectionTargets = DefaultMaxCollectionTargets
	}
	if c.CollectTimeout <= 0 {
		c.CollectTimeout = DefaultCollectTimeout
	}
	if c.AnalysisTimeout <= 0 {
		c.AnalysisTimeout = DefaultAnalysisTimeout
	}
	return c
}

// DeviceReader loads inventory devices. *device.Service implements it.
type DeviceReader interface {
	Get(ctx context.Context, id int64) (device.Device, error)
}

// Connections supplies effective device settings and versioned overrides for registered appliances.
type Connections interface {
	Effective(ctx context.Context, deviceID int64) (access.Connection, error)
	Set(ctx context.Context, actor, deviceID int64, in access.ConnectionInput) (access.Connection, error)
	ForDevices(ctx context.Context, devices []device.Device) (map[int64]access.Connection, error)
}

// Enqueuer queues tasks. *asynq.Client implements it.
type Enqueuer interface {
	EnqueueContext(ctx context.Context, task *asynq.Task, opts ...asynq.Option) (*asynq.TaskInfo, error)
}

// Canceller interrupts running tasks. *asynq.Inspector implements it.
type Canceller interface {
	CancelProcessing(id string) error
}

// Service manages firewall inventory, snapshots, requests and their
// asynchronous work. It enqueues tasks; the Runner executes them.
type Service struct {
	connections Connections
	db          *gorm.DB
	tasks       Enqueuer
	inspector   Canceller
	devices     DeviceReader
	cfg         Config
	now         func() time.Time
}

// NewService returns the Firemon service.
func NewService(db *gorm.DB, tasks Enqueuer, inspector Canceller, devices DeviceReader, connections Connections, cfg Config) *Service {
	return &Service{db: db, tasks: tasks, inspector: inspector, devices: devices, connections: connections, cfg: cfg.withDefaults(), now: time.Now}
}

// Options describes what the module supports and its limits.
func (s *Service) Options() map[string]any {
	profiles := make([]string, 0, len(profileVendors))
	for p := range profileVendors {
		profiles = append(profiles, p)
	}
	slices.Sort(profiles)
	type supported struct {
		Vendor        string `json:"vendor"`
		Parse         bool   `json:"parse"`
		HAObservation bool   `json:"haObservation"`
		Design        bool   `json:"design"`
		Migration     bool   `json:"migration"`
	}
	abilities := make([]supported, 0, len(Vendors))
	for _, name := range Vendors {
		v, err := vendorOf(name)
		if err != nil {
			continue
		}
		p, err := platformOf(v, parse.Limits{})
		if err != nil {
			continue
		}
		_, err = p.MigrationTarget()
		abilities = append(abilities, supported{Vendor: name, Parse: p.Parse != nil, HAObservation: p.HARole != nil, Design: p.Render != nil, Migration: err == nil})
	}
	return map[string]any{
		"vendorCapabilities": abilities, "vendors": Vendors, "kinds": Kinds, "captureProfiles": profiles,
		"maxConfigBytes": s.cfg.MaxConfigBytes, "maxRequestRows": s.cfg.MaxRequestRows,
		"maxCollectionTargets": s.cfg.MaxCollectionTargets, "maxDesignRows": maxBatchRows,
	}
}

// taskPayload is the body of every Firemon task: the row it processes.
type taskPayload struct {
	ID int64 `json:"id"`
}

type enqueueSpec struct {
	typ, taskID, queue string
	id                 int64
	retry              int
	timeout            time.Duration
}

// enqueue queues a task for a row. A duplicate task ID means the task is
// already queued, which is not an error.
func (s *Service) enqueue(ctx context.Context, e enqueueSpec) error {
	e = s.timed(e)
	b, err := json.Marshal(taskPayload{ID: e.id})
	if err != nil {
		return fmt.Errorf("firemon: encode task: %w", err)
	}
	_, err = s.tasks.EnqueueContext(ctx, asynq.NewTask(e.typ, b),
		asynq.Queue(e.queue), asynq.MaxRetry(e.retry), asynq.Timeout(e.timeout), asynq.TaskID(e.taskID))
	if err != nil && !errors.Is(err, asynq.ErrTaskIDConflict) {
		return fmt.Errorf("firemon: enqueue %s: %w", e.taskID, err)
	}
	return nil
}

// cancelTask interrupts a running task. It may have finished already.
func (s *Service) cancelTask(taskID string) {
	_ = s.inspector.CancelProcessing(taskID)
}

func importTask(id int64) enqueueSpec {
	return enqueueSpec{typ: TypeImport, taskID: "firemon-import-" + strconv.FormatInt(id, 10), queue: task.QueueDefault, id: id}
}

func analysisTask(id int64) enqueueSpec {
	return enqueueSpec{typ: TypeAnalyze, taskID: "firemon-analyze-" + strconv.FormatInt(id, 10), queue: task.QueueAnalysis, id: id}
}

func draftTask(id, version int64) enqueueSpec {
	return enqueueSpec{
		typ: TypeDesign, taskID: fmt.Sprintf("firemon-design-%d-v%d", id, version), queue: task.QueueAnalysis, id: id,
	}
}

func collectTask(id int64) enqueueSpec {
	return enqueueSpec{typ: TypeCollect, taskID: "firemon-collect-" + strconv.FormatInt(id, 10), queue: task.QueueDefault, id: id, retry: collectRetries}
}

// hashOf fingerprints request content for idempotency checks.
func hashOf(v any) string {
	b, _ := json.Marshal(v) //nolint:errchkjson // plain request structs always encode
	return string(evidence.DigestOf(b))
}

// keyed is a row created idempotently by (created_by, request_key).
type keyed interface {
	Import | Collection | Analysis | Draft | LifecycleJob
}

// prior returns the row an earlier request with the same key created. The
// same key with different content is ErrKeyReused.
func prior[T keyed](ctx context.Context, db *gorm.DB, actor int64, key, hash string) (*T, error) {
	var row T
	err := db.WithContext(ctx).Take(&row, "created_by = ? AND request_key = ?", actor, key).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil //nolint:nilnil // no earlier request is the normal case
	}
	if err != nil {
		return nil, fmt.Errorf("firemon: find request key: %w", err)
	}
	var stored string
	switch r := any(row).(type) {
	case Import:
		stored = r.PayloadHash
	case Collection:
		stored = r.PayloadHash
	case Analysis:
		stored = r.PayloadHash
	case Draft:
		stored = r.PayloadHash
	case LifecycleJob:
		stored = r.PayloadHash
	}
	if stored != hash {
		return nil, ErrKeyReused
	}
	return &row, nil
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v) //nolint:errchkjson // motor-owned DTOs always encode
	return b
}

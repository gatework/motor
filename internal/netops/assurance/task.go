package assurance

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/task"
)

const (
	assessTask   = "assurance:assess"
	recoverTask  = "assurance:recover"
	assessBudget = 3 * time.Minute
)

// Configure attaches the task queue, Fabric locator and role checker before startup.
func (s *Service) Configure(tasks Enqueuer, locate func(context.Context, Query) ([]Location, error), allowed func(context.Context, int64, string) (bool, error)) {
	s.tasks, s.locate, s.allowed = tasks, locate, allowed
}

// Register installs the read-only assessment worker and lost-task recovery.
func (s *Service) Register(mux *asynq.ServeMux) {
	mux.HandleFunc(assessTask, s.run)
	mux.HandleFunc(recoverTask, s.recover)
}

// Schedule periodically revisits lost tasks.
func (s *Service) Schedule() *asynq.PeriodicTaskConfig {
	return task.Maintenance(recoverTask, "1m", 50*time.Second)
}

func (q *Query) normalize() bool {
	key, err := uuid.Parse(q.RequestKey)
	if err != nil || key == uuid.Nil {
		return false
	}
	q.RequestKey = key.String()
	q.Port = canonical(q.Port)
	q.Endpoint = strings.TrimSpace(q.Endpoint)
	q.VRF = strings.TrimSpace(q.VRF)
	if q.VLAN < 0 || q.VLAN > 4094 || len(q.VRF) > 128 || (q.VRF != "" || q.VLAN > 0) && (q.CircuitID > 0 || q.DeviceID > 0) {
		return false
	}
	switch {
	case q.CircuitID > 0:
		return q.FabricID == 0 && q.Port == "" && q.DeviceID == 0 && q.Endpoint == "" && q.VNI == 0
	case q.DeviceID > 0:
		return q.Port != "" && q.Endpoint == "" && q.VNI == 0 && q.FabricID == 0
	case q.Endpoint != "":
		q.Endpoint = endpointKey(q.Endpoint)
		return q.Port == "" && q.Endpoint != ""
	default:
		return q.FabricID > 0 && q.VNI > 0 && q.Port == ""
	}
}

// Start is idempotent per actor and normalized query.
func (s *Service) Start(ctx context.Context, actor int64, q Query) (Assessment, error) {
	if !q.normalize() {
		return Assessment{}, apperr.ErrInvalid
	}
	row := Assessment{Actor: actor, Query: q, RequestKey: q.RequestKey, Status: "queued"}
	db := s.db.WithContext(ctx)
	res := db.Clauses(clause.OnConflict{DoNothing: true}).Create(&row)
	if res.Error != nil {
		return Assessment{}, fmt.Errorf("assurance: queue: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		if err := db.Take(&row, "actor = ? AND request_key = ?", actor, q.RequestKey).Error; err != nil {
			return Assessment{}, fmt.Errorf("assurance: prior: %w", err)
		}
		if row.Query != q {
			return Assessment{}, apperr.ErrConflict
		}
	}
	if row.Status == "queued" {
		return row, s.enqueue(ctx, row.ID)
	}
	return row, nil
}

// Get restricts a stored diagnosis to the requesting operator.
func (s *Service) Get(ctx context.Context, actor, id int64) (Assessment, error) {
	var row Assessment
	err := s.db.WithContext(ctx).Take(&row, "actor = ? AND id = ?", actor, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Assessment{}, apperr.ErrNotFound
	}
	if err != nil {
		return Assessment{}, fmt.Errorf("assurance: get assessment: %w", err)
	}
	return row, nil
}

func (s *Service) enqueue(ctx context.Context, id int64) error {
	key := strconv.FormatInt(id, 10)
	_, err := s.tasks.EnqueueContext(ctx, asynq.NewTask(assessTask, []byte(key)), asynq.TaskID("assessment-"+key),
		asynq.MaxRetry(0), asynq.Queue(task.QueueAnalysis), asynq.Timeout(assessBudget+time.Minute))
	if err != nil && !errors.Is(err, asynq.ErrTaskIDConflict) {
		return fmt.Errorf("assurance: enqueue: %w", err)
	}
	return nil
}

func (s *Service) run(ctx context.Context, t *asynq.Task) error {
	id, err := strconv.ParseInt(string(t.Payload()), 10, 64)
	if err != nil || id <= 0 {
		return asynq.SkipRetry
	}
	db := s.db.WithContext(ctx)
	claim := db.Model(&Assessment{}).Where("id = ? AND status = 'queued'", id).Update("status", "running")
	if claim.Error != nil {
		return fmt.Errorf("assurance: claim: %w", claim.Error)
	}
	if claim.RowsAffected == 0 {
		return nil
	}
	var row Assessment
	if err := db.Take(&row, id).Error; err != nil {
		return fmt.Errorf("assurance: load: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, assessBudget)
	defer cancel()
	status := "failed"
	var results []Location
	if ok, err := s.allowed(ctx, row.Actor, PermQuery); err == nil && ok {
		results, status = s.diagnose(ctx, row)
	}
	finish, stop := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer stop()
	res := s.db.WithContext(finish).Model(&Assessment{}).Where("id = ? AND status = 'running'", id).
		Select("status", "result", "updated_at").Updates(&Assessment{Result: results, Status: status, UpdatedAt: time.Now()})
	return database.Affected(res, apperr.ErrConflict)
}

func (s *Service) recover(ctx context.Context, _ *asynq.Task) error {
	db := s.db.WithContext(ctx)
	if err := db.Model(&Assessment{}).Where("status = 'running' AND updated_at < ?", time.Now().Add(-assessBudget-2*time.Minute)).
		Update("status", "failed").Error; err != nil {
		return fmt.Errorf("assurance: expire: %w", err)
	}
	var ids []int64
	if err := db.Model(&Assessment{}).Where("status = 'queued' AND updated_at < ?", time.Now().Add(-time.Minute)).Order("id").Limit(100).Pluck("id", &ids).Error; err != nil {
		return fmt.Errorf("assurance: recover: %w", err)
	}
	for _, id := range ids {
		if err := s.enqueue(ctx, id); err != nil {
			return err
		}
	}
	return nil
}

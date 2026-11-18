package job

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/hibiken/asynq"
	"gorm.io/gorm"
)

// Schedule supplies the asynq periodic task manager with every enabled job
// plus the fixed housekeeping entries other domains declare.
type Schedule struct {
	db     *gorm.DB
	static []*asynq.PeriodicTaskConfig
	log    *slog.Logger
}

// NewSchedule returns the provider. static entries are always scheduled.
func NewSchedule(db *gorm.DB, static []*asynq.PeriodicTaskConfig, log *slog.Logger) *Schedule {
	return &Schedule{db: db, static: static, log: log}
}

// GetConfigs implements asynq.PeriodicTaskConfigProvider. asynq calls it
// without a context; a bounded one keeps a slow database from stalling the
// scheduler.
func (s *Schedule) GetConfigs() ([]*asynq.PeriodicTaskConfig, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var jobs []Job
	if err := s.db.WithContext(ctx).Where("status = ?", StatusEnabled).Order("id").Find(&jobs).Error; err != nil {
		return nil, fmt.Errorf("job: load schedule: %w", err)
	}
	out := make([]*asynq.PeriodicTaskConfig, 0, len(jobs)+len(s.static))
	out = append(out, s.static...)
	for _, j := range jobs {
		t, opts, err := runTask(j, TriggerSchedule)
		if err != nil {
			s.log.ErrorContext(ctx, "job skipped from schedule", slog.Int64("job_id", j.ID), slog.Any("error", err))
			continue
		}
		out = append(out, &asynq.PeriodicTaskConfig{Cronspec: j.Cron, Task: t, Opts: opts})
	}
	return out, nil
}

var _ asynq.PeriodicTaskConfigProvider = (*Schedule)(nil)

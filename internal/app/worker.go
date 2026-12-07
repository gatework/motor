package app

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/hibiken/asynq"

	"github.com/gatework/motor/internal/job"
	"github.com/gatework/motor/internal/platform/task"
)

// RunWorker processes tasks and runs the periodic schedule until ctx is
// cancelled, then lets in-flight tasks finish within the shutdown budget.
func (a *App) RunWorker(ctx context.Context) error {
	mux := asynq.NewServeMux()
	mux.Use(task.Observe(a.log))
	a.jobRunner.Register(mux)
	a.recovery.Register(mux)
	if err := a.net.RegisterTasks(ctx, mux); err != nil {
		return err
	}

	scheduler, err := asynq.NewPeriodicTaskManager(asynq.PeriodicTaskManagerOpts{
		// Its own connection: the manager closes it on shutdown.
		RedisConnOpt:               task.RedisOpt(a.cfg.Redis),
		PeriodicTaskConfigProvider: job.NewSchedule(a.db, a.net.Schedule(), a.log),
		SyncInterval:               30 * time.Second,
		SchedulerOpts: &asynq.SchedulerOpts{
			Location: time.Local,
			Logger:   task.NewLogger(a.log.With(slog.String("component", "scheduler"))),
			LogLevel: asynq.WarnLevel,
		},
	})
	if err != nil {
		return fmt.Errorf("app: scheduler: %w", err)
	}

	srv := task.NewServer(a.cfg, a.log)
	if err := srv.Start(mux); err != nil {
		return fmt.Errorf("app: start worker: %w", err)
	}
	if err := scheduler.Start(); err != nil {
		srv.Shutdown()
		return fmt.Errorf("app: start scheduler: %w", err)
	}
	a.log.InfoContext(ctx, "worker started")
	<-ctx.Done()
	scheduler.Shutdown()
	srv.Shutdown()
	a.log.InfoContext(ctx, "worker stopped")
	return nil
}

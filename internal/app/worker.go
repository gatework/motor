package app

import (
	"context"
	"fmt"

	"github.com/hibiken/asynq"

	"github.com/gatework/motor/internal/platform/task"
)

// RunWorker processes tasks until ctx is cancelled, then lets in-flight
// tasks finish within the shutdown budget.
func (a *App) RunWorker(ctx context.Context) error {
	mux := asynq.NewServeMux()
	mux.Use(task.Observe(a.log))
	a.registerTasks(mux)

	srv := task.NewServer(a.cfg, a.log)
	if err := srv.Start(mux); err != nil {
		return fmt.Errorf("app: start worker: %w", err)
	}
	a.log.InfoContext(ctx, "worker started")
	<-ctx.Done()
	srv.Shutdown()
	a.log.InfoContext(ctx, "worker stopped")
	return nil
}

// registerTasks mounts every domain's task handlers.
func (a *App) registerTasks(_ *asynq.ServeMux) {}

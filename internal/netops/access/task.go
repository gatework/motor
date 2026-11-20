package access

import (
	"context"
	"log/slog"
	"time"

	"github.com/hibiken/asynq"

	"github.com/gatework/motor/internal/platform/task"
)

// TypeSweep is the periodic task that quarantines expired leases.
const TypeSweep = "access:sweep"

// Sweeper runs the lease sweep as a task.
type Sweeper struct {
	leases *Leases
	log    *slog.Logger
}

// NewSweeper returns the sweep task handler.
func NewSweeper(leases *Leases, log *slog.Logger) *Sweeper {
	return &Sweeper{leases: leases, log: log}
}

// Register mounts the sweep handler.
func (s *Sweeper) Register(mux *asynq.ServeMux) {
	mux.HandleFunc(TypeSweep, s.handle)
}

// Schedule returns the periodic entry that runs the sweep every minute.
func (s *Sweeper) Schedule() *asynq.PeriodicTaskConfig {
	return &asynq.PeriodicTaskConfig{
		Cronspec: "@every 1m",
		Task:     asynq.NewTask(TypeSweep, nil),
		Opts:     []asynq.Option{asynq.Queue(task.QueueLow), asynq.MaxRetry(0), asynq.Unique(50 * time.Second)},
	}
}

func (s *Sweeper) handle(ctx context.Context, _ *asynq.Task) error {
	n, err := s.leases.Sweep(ctx)
	if err != nil {
		return err
	}
	if n > 0 {
		s.log.WarnContext(ctx, "expired device leases quarantined", slog.Int64("count", n))
	}
	return nil
}

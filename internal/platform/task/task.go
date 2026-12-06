// Package task wires asynq into motor: queue names, the server with
// structured logging and panic recovery, and the client used to enqueue.
//
// Domains define their own task types and handlers. A task payload names a
// PostgreSQL row; the row records state and outcome (see GLOSSARY.md).
package task

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/hibiken/asynq"

	"github.com/gatework/motor/internal/config"
)

// Queue names, from most to least urgent.
const (
	QueueCritical = "critical"
	QueueDefault  = "default"
	QueueAnalysis = "analysis"
	QueueLow      = "low"
)

// Maintenance schedules a low-priority task with no retries.
// The interval uses Go duration syntax.
func Maintenance(typ, interval string, unique time.Duration) *asynq.PeriodicTaskConfig {
	return &asynq.PeriodicTaskConfig{
		Cronspec: "@every " + interval,
		Task:     asynq.NewTask(typ, nil),
		Opts:     []asynq.Option{asynq.Queue(QueueLow), asynq.MaxRetry(0), asynq.Unique(unique)},
	}
}

// RedisOpt converts the Redis configuration for asynq.
func RedisOpt(c config.Redis) asynq.RedisClientOpt {
	return asynq.RedisClientOpt{Addr: c.Addr, Password: c.Password, DB: c.DB}
}

// NewServer returns an asynq server that processes the configured queues.
// The caller runs it with Start and stops it with Shutdown.
func NewServer(cfg config.Config, log *slog.Logger) *asynq.Server {
	log = log.With(slog.String("component", "asynq"))
	return asynq.NewServer(RedisOpt(cfg.Redis), asynq.Config{
		Concurrency:     cfg.Worker.Concurrency,
		Queues:          cfg.Worker.Queues,
		ShutdownTimeout: cfg.Shutdown.Timeout,
		Logger:          NewLogger(log),
		LogLevel:        asynq.WarnLevel,
		ErrorHandler: asynq.ErrorHandlerFunc(func(ctx context.Context, t *asynq.Task, err error) {
			id, _ := asynq.GetTaskID(ctx)
			retried, _ := asynq.GetRetryCount(ctx)
			log.ErrorContext(ctx, "task failed",
				slog.String("task_type", t.Type()),
				slog.String("task_id", id),
				slog.Int("retried", retried),
				slog.Any("error", err),
			)
		}),
	})
}

// Observe logs the duration of every task and recovers panics into errors
// so one faulty handler cannot take the worker down.
func Observe(log *slog.Logger) asynq.MiddlewareFunc {
	return func(next asynq.Handler) asynq.Handler {
		return asynq.HandlerFunc(func(ctx context.Context, t *asynq.Task) (err error) {
			start := time.Now()
			defer func() {
				if r := recover(); r != nil {
					err = fmt.Errorf("task: %s panicked: %v", t.Type(), r)
				}
				log.InfoContext(ctx, "task processed",
					slog.String("task_type", t.Type()),
					slog.Duration("duration", time.Since(start)),
					slog.Bool("ok", err == nil),
				)
			}()
			return next.ProcessTask(ctx, t)
		})
	}
}

// Logger adapts slog to asynq's logger interface.
type Logger struct {
	log *slog.Logger
}

// NewLogger returns an asynq logger that writes to log.
func NewLogger(log *slog.Logger) Logger {
	return Logger{log: log}
}

// Debug implements asynq.Logger.
func (l Logger) Debug(args ...any) { l.log.Debug("asynq", slog.String("detail", fmt.Sprint(args...))) }

// Info implements asynq.Logger.
func (l Logger) Info(args ...any) { l.log.Info("asynq", slog.String("detail", fmt.Sprint(args...))) }

// Warn implements asynq.Logger.
func (l Logger) Warn(args ...any) { l.log.Warn("asynq", slog.String("detail", fmt.Sprint(args...))) }

// Error implements asynq.Logger.
func (l Logger) Error(args ...any) { l.log.Error("asynq", slog.String("detail", fmt.Sprint(args...))) }

// Fatal implements asynq.Logger. It logs at error level and does not exit:
// the process lifecycle belongs to the command, not to a library.
func (l Logger) Fatal(args ...any) {
	l.log.Error("asynq fatal", slog.String("detail", fmt.Sprint(args...)))
}

var _ asynq.Logger = Logger{}

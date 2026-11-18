// Package job runs operator-defined scheduled jobs: an HTTP GET or a
// builtin function, on a cron schedule or on demand. The asynq periodic
// task manager in the worker enqueues runs; each run is recorded with its
// output in job_runs.
package job

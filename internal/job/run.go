package job

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"syscall"
	"time"

	"github.com/hibiken/asynq"
	"gorm.io/gorm"

	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/page"
)

// TypeRun is the task that runs one job.
const TypeRun = "job:run"

const maxOutput = 64 << 10

// Trigger is what started a run.
type Trigger string

// Triggers.
const (
	TriggerSchedule Trigger = "schedule"
	TriggerManual   Trigger = "manual"
)

// RunStatus is the state of a run.
type RunStatus string

// Run statuses.
const (
	RunRunning   RunStatus = "running"
	RunSucceeded RunStatus = "succeeded"
	RunFailed    RunStatus = "failed"
)

// Run is one execution of a job.
type Run struct {
	ID         int64      `json:"id"`
	JobID      int64      `json:"jobId"`
	Trigger    Trigger    `json:"trigger"`
	Status     RunStatus  `json:"status"`
	Output     string     `json:"output"`
	Error      string     `json:"error"`
	StartedAt  time.Time  `json:"startedAt"`
	FinishedAt *time.Time `json:"finishedAt"`
}

// TableName implements gorm's tabler.
func (Run) TableName() string { return "job_runs" }

type runPayload struct {
	JobID   int64   `json:"jobId"`
	Trigger Trigger `json:"trigger"`
}

func newRunTask(jobID int64, trigger Trigger) (*asynq.Task, error) {
	b, err := json.Marshal(runPayload{JobID: jobID, Trigger: trigger})
	if err != nil {
		return nil, fmt.Errorf("job: encode payload: %w", err)
	}
	return asynq.NewTask(TypeRun, b), nil
}

// Runner executes job runs and lists their history.
type Runner struct {
	db       *gorm.DB
	builtins Builtins
	client   *http.Client
	log      *slog.Logger
}

// NewRunner returns the runner.
func NewRunner(db *gorm.DB, builtins Builtins, log *slog.Logger) *Runner {
	return &Runner{db: db, builtins: builtins, client: newHTTPClient(), log: log}
}

// Register mounts the run handler.
func (r *Runner) Register(mux *asynq.ServeMux) {
	mux.HandleFunc(TypeRun, r.handle)
}

// Runs returns one page of a job's runs, newest first.
func (r *Runner) Runs(ctx context.Context, jobID int64, q page.Query) (page.Result[Run], error) {
	res, err := database.Paginate[Run](r.db.WithContext(ctx).Model(&Run{}).
		Where("job_id = ?", jobID).Order("id DESC"), q)
	if err != nil {
		return page.Result[Run]{}, fmt.Errorf("job: list runs: %w", err)
	}
	return res, nil
}

// Run returns one run.
func (r *Runner) Run(ctx context.Context, id int64) (Run, error) {
	var run Run
	err := r.db.WithContext(ctx).Take(&run, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Run{}, ErrRunNotFound
	}
	if err != nil {
		return Run{}, fmt.Errorf("job: run %d: %w", id, err)
	}
	return run, nil
}

// handle records a run, executes the job and stores the outcome. The job
// failing is recorded in the run, not returned to asynq: a failed job is a
// result, not a delivery problem to retry.
func (r *Runner) handle(ctx context.Context, t *asynq.Task) error {
	var p runPayload
	if err := json.Unmarshal(t.Payload(), &p); err != nil {
		return fmt.Errorf("job: decode payload: %w: %w", err, asynq.SkipRetry)
	}
	var j Job
	err := r.db.WithContext(ctx).Take(&j, p.JobID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil // deleted after it was queued
	}
	if err != nil {
		return fmt.Errorf("job: load %d: %w", p.JobID, err)
	}
	if p.Trigger == TriggerSchedule && j.Status != StatusEnabled {
		return nil // disabled after the scheduler last synced
	}
	run := Run{JobID: j.ID, Trigger: p.Trigger, Status: RunRunning, StartedAt: time.Now()}
	if err := r.db.WithContext(ctx).Create(&run).Error; err != nil {
		return fmt.Errorf("job: start run: %w", err)
	}

	output, runErr := r.execute(ctx, j)
	now := time.Now()
	update := map[string]any{"status": RunSucceeded, "output": clip(output), "finished_at": now}
	if runErr != nil {
		update["status"] = RunFailed
		update["error"] = clip(runErr.Error())
	}
	// Record the outcome even when the run was cancelled by its timeout.
	if err := r.db.WithContext(context.WithoutCancel(ctx)).Model(&Run{}).Where("id = ?", run.ID).Updates(update).Error; err != nil {
		return fmt.Errorf("job: finish run %d: %w", run.ID, err)
	}
	if runErr != nil {
		r.log.WarnContext(ctx, "job run failed", slog.Int64("job_id", j.ID), slog.Int64("run_id", run.ID), slog.Any("error", runErr))
	}
	return nil
}

func (r *Runner) execute(ctx context.Context, j Job) (string, error) {
	switch j.Kind {
	case KindHTTP:
		return r.get(ctx, j.Target)
	case KindBuiltin:
		b, ok := r.builtins.lookup(j.Target)
		if !ok {
			return "", fmt.Errorf("unknown builtin %q", j.Target)
		}
		return b.Run(ctx, j.Args)
	}
	return "", fmt.Errorf("unknown job kind %q", j.Kind)
}

func (r *Runner) get(ctx context.Context, target string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "", fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("User-Agent", "motor-job")
	resp, err := r.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }() // response body is read-only
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOutput))
	if err != nil {
		return "", fmt.Errorf("read response: %w", err)
	}
	out := fmt.Sprintf("HTTP %d\n%s", resp.StatusCode, body)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return out, fmt.Errorf("status %d", resp.StatusCode)
	}
	return out, nil
}

// newHTTPClient refuses loopback, link-local and unspecified addresses so a
// job cannot reach the host's own services or cloud metadata endpoints.
// Private networks stay reachable: motor runs inside operator networks.
func newHTTPClient() *http.Client {
	dialer := &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("job: dial %s: %w", address, err)
			}
			ip := net.ParseIP(host)
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
				return fmt.Errorf("job: address %s is not allowed", host)
			}
			return nil
		},
	}
	return &http.Client{
		Transport: &http.Transport{
			DialContext:           dialer.DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			MaxIdleConns:          10,
			IdleConnTimeout:       90 * time.Second,
		},
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("job: too many redirects")
			}
			return nil
		},
	}
}

func clip(s string) string {
	if len(s) <= maxOutput {
		return s
	}
	return strings.ToValidUTF8(s[:maxOutput], "")
}

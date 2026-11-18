package diagnostic

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"sync"
	"time"

	"github.com/go-redis/redis_rate/v10"
	"gorm.io/gorm"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/database"
)

// Errors returned by the diagnostic package.
var (
	ErrNotFound    = apperr.New(apperr.KindNotFound, "diagnostic.not_found", "诊断任务不存在")
	ErrBusy        = apperr.New(apperr.KindTooManyRequests, "diagnostic.busy", "诊断任务过多，请稍后再试")
	ErrRateLimited = apperr.New(apperr.KindTooManyRequests, "diagnostic.rate_limited", "诊断次数过多，请稍后再试")
	ErrUnavailable = apperr.New(apperr.KindUnavailable, "diagnostic.tool_unavailable", "服务器未安装该诊断工具")
	ErrNoPort      = apperr.New(apperr.KindTooManyRequests, "diagnostic.no_server_port", "iperf3 服务端口已全部占用")
	ErrFinished    = apperr.New(apperr.KindConflict, "diagnostic.finished", "诊断任务已结束")
)

// Status is the state of a run.
type Status string

// Run statuses.
const (
	StatusRunning    Status = "running"
	StatusCancelling Status = "cancelling"
	StatusSucceeded  Status = "succeeded"
	StatusFailed     Status = "failed"
	StatusCancelled  Status = "cancelled"
)

const flushInterval = 500 * time.Millisecond

// Run is one probe.
type Run struct {
	ID         int64      `json:"id"`
	UserID     int64      `json:"-"`
	Tool       string     `json:"tool"`
	Mode       string     `json:"mode"`
	Target     string     `json:"target"`
	Family     string     `json:"family"`
	Port       int        `json:"port"`
	Command    string     `json:"command"`
	Status     Status     `json:"status"`
	Output     string     `json:"output"`
	Truncated  bool       `json:"truncated"`
	ExitCode   *int       `json:"exitCode"`
	Error      string     `json:"error"`
	Host       string     `json:"host"`
	StartedAt  time.Time  `json:"startedAt"`
	FinishedAt *time.Time `json:"finishedAt"`
}

// TableName implements gorm's tabler.
func (Run) TableName() string { return "diagnostic_runs" }

// Config bounds the probes this process runs.
type Config struct {
	Name          string        // shown to operators as the probe origin
	PublicHost    string        // address clients use to reach iperf3 servers
	ServerPorts   []int         // ports iperf3 server mode may listen on
	MaxConcurrent int           // probes running at once in this process
	RateLimit     int           // runs per user per RateWindow
	RateWindow    time.Duration //
}

// ServerInfo describes the probe origin.
type ServerInfo struct {
	Name        string          `json:"name"`
	PublicHost  string          `json:"publicHost"`
	ServerPorts []int           `json:"serverPorts"`
	Tools       map[string]bool `json:"tools"`
}

// Service starts, observes and stops probes. Probes run as child processes
// of this API process; their state and output live in PostgreSQL so any
// replica can serve polls and cancellations.
type Service struct {
	db      *gorm.DB
	limiter *redis_rate.Limiter
	cfg     Config
	log     *slog.Logger
	sem     chan struct{}

	mu      sync.Mutex
	cancels map[int64]context.CancelFunc
	wg      sync.WaitGroup
	closed  bool
}

// NewService returns the diagnostic service. limiter may be nil to disable
// the per-user rate limit.
func NewService(db *gorm.DB, limiter *redis_rate.Limiter, cfg Config, log *slog.Logger) *Service {
	cfg.MaxConcurrent = max(cfg.MaxConcurrent, 1)
	return &Service{
		db: db, limiter: limiter, cfg: cfg, log: log,
		sem: make(chan struct{}, cfg.MaxConcurrent), cancels: map[int64]context.CancelFunc{},
	}
}

// Server reports the probe origin and which tools are installed.
func (s *Service) Server() ServerInfo {
	tools := make(map[string]bool, len(Tools))
	for _, t := range Tools {
		_, err := exec.LookPath(t)
		tools[t] = err == nil
	}
	return ServerInfo{Name: s.cfg.Name, PublicHost: s.cfg.PublicHost, ServerPorts: s.cfg.ServerPorts, Tools: tools}
}

// Start validates r and launches the probe. It returns once the run is
// recorded; the probe continues in the background.
func (s *Service) Start(ctx context.Context, userID int64, r Request) (Run, error) {
	if _, err := exec.LookPath(r.Tool); err != nil {
		return Run{}, ErrUnavailable
	}
	if err := s.allow(ctx, userID); err != nil {
		return Run{}, err
	}
	select {
	case s.sem <- struct{}{}:
	default:
		return Run{}, ErrBusy
	}
	run, cmd, err := s.record(ctx, userID, r)
	if err != nil {
		<-s.sem
		return Run{}, err
	}
	runCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cmd.timeout)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		cancel()
		<-s.sem
		s.finish(ctx, run.ID, StatusCancelled, nil, "server shutting down", nil)
		return Run{}, apperr.ErrUnavailable
	}
	s.cancels[run.ID] = cancel
	s.wg.Add(1)
	s.mu.Unlock()
	go func() {
		defer s.wg.Done()
		defer func() { <-s.sem }()
		defer s.forget(run.ID)
		s.execute(runCtx, run.ID, cmd)
	}()
	return run, nil
}

// Get returns one of the user's runs.
func (s *Service) Get(ctx context.Context, userID, id int64) (Run, error) {
	var r Run
	err := s.db.WithContext(ctx).Take(&r, "id = ? AND user_id = ?", id, userID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Run{}, ErrNotFound
	}
	if err != nil {
		return Run{}, fmt.Errorf("diagnostic: get %d: %w", id, err)
	}
	return r, nil
}

// Stop asks a running probe to stop. The replica running it observes the
// request within one flush interval.
func (s *Service) Stop(ctx context.Context, userID, id int64) error {
	res := s.db.WithContext(ctx).Model(&Run{}).Where("id = ? AND user_id = ? AND status = ?", id, userID, StatusRunning).
		Update("status", StatusCancelling)
	if err := database.Affected(res, ErrFinished); err != nil {
		if _, gerr := s.Get(ctx, userID, id); gerr != nil {
			return gerr
		}
		return err
	}
	s.mu.Lock()
	if cancel, ok := s.cancels[id]; ok {
		cancel()
	}
	s.mu.Unlock()
	return nil
}

// Shutdown stops every running probe and waits for them to record their
// outcome, or for ctx to end.
func (s *Service) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.closed = true
	for _, cancel := range s.cancels {
		cancel()
	}
	s.mu.Unlock()
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("diagnostic: shutdown: %w", ctx.Err())
	}
}

func (s *Service) allow(ctx context.Context, userID int64) error {
	if s.limiter == nil || s.cfg.RateLimit <= 0 {
		return nil
	}
	res, err := s.limiter.Allow(ctx, fmt.Sprintf("diagnostic:user:%d", userID),
		redis_rate.Limit{Rate: s.cfg.RateLimit, Burst: s.cfg.RateLimit, Period: s.cfg.RateWindow})
	if err != nil {
		return fmt.Errorf("diagnostic: rate limit: %w", err)
	}
	if res.Allowed == 0 {
		return ErrRateLimited
	}
	return nil
}

// record validates r and inserts the run. A server-mode run takes the
// first free port; the partial unique index arbitrates between replicas.
func (s *Service) record(ctx context.Context, userID int64, r Request) (Run, command, error) {
	ports := []int{0}
	if r.Mode == "server" {
		ports = s.cfg.ServerPorts
	}
	for _, port := range ports {
		cmd, err := build(r, port)
		if err != nil {
			return Run{}, command{}, err
		}
		run := Run{
			UserID: userID, Tool: cmd.tool, Mode: cmd.mode, Target: cmd.target, Family: cmd.family,
			Port: cmd.port, Command: cmd.String(), Status: StatusRunning, Host: s.cfg.Name, StartedAt: time.Now(),
		}
		err = s.db.WithContext(ctx).Create(&run).Error
		if database.IsDuplicate(err) {
			continue
		}
		if err != nil {
			return Run{}, command{}, fmt.Errorf("diagnostic: record run: %w", err)
		}
		return run, cmd, nil
	}
	return Run{}, command{}, ErrNoPort
}

// execute runs the probe, flushing output and watching for cancellation
// until it exits.
func (s *Service) execute(ctx context.Context, id int64, c command) {
	proc := exec.CommandContext(ctx, c.tool, c.args...) //nolint:gosec // tool and arguments come from build, which validates every value
	configureProcess(proc)
	out := &capped{limit: maxOutput}
	proc.Stdout, proc.Stderr = out, out
	if err := proc.Start(); err != nil {
		s.finish(ctx, id, StatusFailed, nil, "start failed", out)
		return
	}
	waited := make(chan error, 1)
	go func() { waited <- proc.Wait() }()

	tick := time.NewTicker(flushInterval)
	defer tick.Stop()
	for {
		select {
		case err := <-waited:
			s.complete(ctx, id, err, out)
			return
		case <-tick.C:
			if s.flush(ctx, id, out) == StatusCancelling {
				s.cancel(id)
			}
		}
	}
}

func (s *Service) complete(ctx context.Context, id int64, err error, out *capped) {
	var code *int
	if ee, ok := errors.AsType[*exec.ExitError](err); ok {
		c := ee.ExitCode()
		code = &c
	} else if err == nil {
		c := 0
		code = &c
	}
	switch {
	case s.cancelRequested(ctx, id):
		s.finish(ctx, id, StatusCancelled, code, "", out)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		s.finish(ctx, id, StatusFailed, code, "timeout", out)
	case ctx.Err() != nil:
		s.finish(ctx, id, StatusCancelled, code, "", out)
	case err != nil:
		s.finish(ctx, id, StatusFailed, code, "exit status", out)
	default:
		s.finish(ctx, id, StatusSucceeded, code, "", out)
	}
}

// flush stores the output so far and returns the run's current status.
func (s *Service) flush(ctx context.Context, id int64, out *capped) Status {
	text, truncated := out.snapshot()
	var st Status
	err := s.db.WithContext(ctx).Raw(
		"UPDATE diagnostic_runs SET output = ?, truncated = ? WHERE id = ? RETURNING status", text, truncated, id,
	).Scan(&st).Error
	if err != nil {
		s.log.WarnContext(ctx, "diagnostic flush failed", slog.Int64("run_id", id), slog.Any("error", err))
	}
	return st
}

func (s *Service) cancelRequested(ctx context.Context, id int64) bool {
	var st Status
	err := s.db.WithContext(context.WithoutCancel(ctx)).Model(&Run{}).Select("status").Where("id = ?", id).Scan(&st).Error
	return err == nil && st == StatusCancelling
}

// finish records the outcome. It outlives ctx: the run's own deadline or
// cancellation must not prevent recording that it ended.
func (s *Service) finish(ctx context.Context, id int64, st Status, code *int, reason string, out *capped) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	update := map[string]any{"status": st, "exit_code": code, "error": reason, "finished_at": time.Now()}
	if out != nil {
		update["output"], update["truncated"] = out.snapshot()
	}
	if err := s.db.WithContext(ctx).Model(&Run{}).Where("id = ?", id).Updates(update).Error; err != nil {
		s.log.ErrorContext(ctx, "diagnostic outcome not recorded", slog.Int64("run_id", id), slog.Any("error", err))
	}
}

func (s *Service) cancel(id int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.cancels[id]; ok {
		c()
	}
}

func (s *Service) forget(id int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.cancels[id]; ok {
		c()
		delete(s.cancels, id)
	}
}

// capped is a concurrency-safe buffer that keeps the first limit bytes.
type capped struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (c *capped) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	room := c.limit - c.buf.Len()
	if room <= 0 {
		c.truncated = true
		return len(p), nil
	}
	if len(p) > room {
		c.truncated = true
		c.buf.Write(p[:room])
		return len(p), nil
	}
	c.buf.Write(p)
	return len(p), nil
}

func (c *capped) snapshot() (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return string(bytes.ToValidUTF8(c.buf.Bytes(), nil)), c.truncated
}

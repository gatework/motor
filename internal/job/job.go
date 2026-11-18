package job

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/hibiken/asynq"
	"github.com/robfig/cron/v3"
	"gorm.io/gorm"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/page"
	"github.com/gatework/motor/internal/platform/task"
)

// Errors returned by the job package.
var (
	ErrJobNotFound  = apperr.New(apperr.KindNotFound, "job.not_found", "任务不存在")
	ErrRunNotFound  = apperr.New(apperr.KindNotFound, "job.run_not_found", "运行记录不存在")
	ErrCron         = apperr.New(apperr.KindInvalid, "job.cron_invalid", "Cron 表达式无效")
	ErrTarget       = apperr.New(apperr.KindInvalid, "job.target_invalid", "任务目标无效")
	ErrAlreadyQueue = apperr.New(apperr.KindConflict, "job.already_queued", "任务已在执行队列中")
)

// Kind is how a job runs.
type Kind string

// Kinds.
const (
	KindHTTP    Kind = "http"    // GET the target URL
	KindBuiltin Kind = "builtin" // run a function motor registers
)

// Status is whether a job is scheduled.
type Status string

// Statuses.
const (
	StatusEnabled  Status = "enabled"
	StatusDisabled Status = "disabled"
)

// Job is a scheduled piece of work.
type Job struct {
	ID             int64     `json:"id"`
	Name           string    `json:"name"`
	Group          string    `json:"group"`
	Kind           Kind      `json:"kind"`
	Target         string    `json:"target"`
	Args           string    `json:"args"`
	Cron           string    `json:"cron"`
	Status         Status    `json:"status"`
	TimeoutSeconds int       `json:"timeoutSeconds"`
	Remark         string    `json:"remark"`
	CreatedBy      *int64    `json:"-"`
	UpdatedBy      *int64    `json:"-"`
	CreatedAt      time.Time `json:"createdAt"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

// TableName implements gorm's tabler.
func (Job) TableName() string { return "jobs" }

// Input is the editable part of a job.
type Input struct {
	Name           string `json:"name" binding:"required,max=64"`
	Group          string `json:"group" binding:"max=32"`
	Kind           Kind   `json:"kind" binding:"required,oneof=http builtin"`
	Target         string `json:"target" binding:"required,max=1000"`
	Args           string `json:"args" binding:"max=4000"`
	Cron           string `json:"cron" binding:"required,max=100"`
	Status         Status `json:"status" binding:"required,oneof=enabled disabled"`
	TimeoutSeconds int    `json:"timeoutSeconds" binding:"omitempty,min=1,max=3600"`
	Remark         string `json:"remark" binding:"max=500"`
}

// Filter selects jobs for a list.
type Filter struct {
	page.Query

	Keyword string `form:"keyword"`
	Group   string `form:"group"`
	Status  Status `form:"status"`
}

// Service manages job definitions and starts runs.
type Service struct {
	db       *gorm.DB
	tasks    *asynq.Client
	builtins Builtins
}

// NewService returns the job service.
func NewService(db *gorm.DB, tasks *asynq.Client, builtins Builtins) *Service {
	return &Service{db: db, tasks: tasks, builtins: builtins}
}

// List returns one page of jobs.
func (s *Service) List(ctx context.Context, f Filter) (page.Result[Job], error) {
	q := s.db.WithContext(ctx).Model(&Job{})
	if f.Keyword != "" {
		q = q.Where("name ILIKE ?", database.Like(f.Keyword))
	}
	if f.Group != "" {
		q = q.Where(`"group" = ?`, f.Group)
	}
	if f.Status != "" {
		q = q.Where("status = ?", f.Status)
	}
	res, err := database.Paginate[Job](q.Order("id"), f.Query)
	if err != nil {
		return page.Result[Job]{}, fmt.Errorf("job: list: %w", err)
	}
	return res, nil
}

// Get returns one job.
func (s *Service) Get(ctx context.Context, id int64) (Job, error) {
	var j Job
	err := s.db.WithContext(ctx).Take(&j, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Job{}, ErrJobNotFound
	}
	if err != nil {
		return Job{}, fmt.Errorf("job: get %d: %w", id, err)
	}
	return j, nil
}

// Create adds a job.
func (s *Service) Create(ctx context.Context, actor int64, in Input) (Job, error) {
	if err := s.validate(in); err != nil {
		return Job{}, err
	}
	j := Job{CreatedBy: &actor, UpdatedBy: &actor}
	apply(&j, in)
	if err := s.db.WithContext(ctx).Create(&j).Error; err != nil {
		return Job{}, fmt.Errorf("job: create: %w", err)
	}
	return j, nil
}

// Update edits a job. The scheduler picks the change up on its next sync.
func (s *Service) Update(ctx context.Context, actor, id int64, in Input) (Job, error) {
	if err := s.validate(in); err != nil {
		return Job{}, err
	}
	var j Job
	apply(&j, in)
	res := s.db.WithContext(ctx).Model(&Job{}).Where("id = ?", id).Updates(map[string]any{
		"name": j.Name, "group": j.Group, "kind": j.Kind, "target": j.Target, "args": j.Args,
		"cron": j.Cron, "status": j.Status, "timeout_seconds": j.TimeoutSeconds, "remark": j.Remark,
		"updated_by": actor, "updated_at": time.Now(),
	})
	if err := database.Affected(res, ErrJobNotFound); err != nil {
		return Job{}, err
	}
	return s.Get(ctx, id)
}

// SetStatus enables or disables a job's schedule.
func (s *Service) SetStatus(ctx context.Context, actor, id int64, status Status) error {
	res := s.db.WithContext(ctx).Model(&Job{}).Where("id = ?", id).
		Updates(map[string]any{"status": status, "updated_by": actor, "updated_at": time.Now()})
	return database.Affected(res, ErrJobNotFound)
}

// Delete removes jobs and their run history.
func (s *Service) Delete(ctx context.Context, ids []int64) error {
	if err := s.db.WithContext(ctx).Where("id IN ?", ids).Delete(&Job{}).Error; err != nil {
		return fmt.Errorf("job: delete: %w", err)
	}
	return nil
}

// RunNow queues one run of the job outside its schedule.
func (s *Service) RunNow(ctx context.Context, id int64) error {
	j, err := s.Get(ctx, id)
	if err != nil {
		return err
	}
	t, opts, err := runTask(j, TriggerManual)
	if err != nil {
		return err
	}
	_, err = s.tasks.EnqueueContext(ctx, t, opts...)
	if errors.Is(err, asynq.ErrDuplicateTask) {
		return ErrAlreadyQueue
	}
	if err != nil {
		return fmt.Errorf("job: enqueue %d: %w", id, err)
	}
	return nil
}

// Builtins lists the functions a builtin job can run.
func (s *Service) Builtins() []BuiltinInfo {
	return s.builtins.Info()
}

func (s *Service) validate(in Input) error {
	if _, err := cron.ParseStandard(in.Cron); err != nil {
		return ErrCron.WithMessage("Cron 表达式无效: " + err.Error())
	}
	switch in.Kind {
	case KindHTTP:
		u, err := url.Parse(in.Target)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return ErrTarget.WithMessage("HTTP 任务的目标必须是 http(s) URL")
		}
	case KindBuiltin:
		if _, ok := s.builtins.lookup(in.Target); !ok {
			return ErrTarget.WithMessage("未知的内置任务: " + in.Target)
		}
	default:
		return ErrTarget
	}
	return nil
}

func apply(j *Job, in Input) {
	j.Name, j.Group, j.Kind, j.Target, j.Args = in.Name, in.Group, in.Kind, in.Target, in.Args
	j.Cron, j.Status, j.Remark = in.Cron, in.Status, in.Remark
	j.TimeoutSeconds = in.TimeoutSeconds
	if j.TimeoutSeconds == 0 {
		j.TimeoutSeconds = 60
	}
	if j.Group == "" {
		j.Group = "default"
	}
}

// runTask builds the task that runs j once.
func runTask(j Job, trigger Trigger) (*asynq.Task, []asynq.Option, error) {
	t, err := newRunTask(j.ID, trigger)
	if err != nil {
		return nil, nil, err
	}
	timeout := time.Duration(j.TimeoutSeconds) * time.Second
	return t, []asynq.Option{
		asynq.Queue(task.QueueDefault),
		asynq.Timeout(timeout),
		asynq.MaxRetry(0),
		// One run per job at a time, and scheduler replicas collapse into
		// one enqueue for the same tick.
		asynq.Unique(max(timeout, 30*time.Second)),
	}, nil
}

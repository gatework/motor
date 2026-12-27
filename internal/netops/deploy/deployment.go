package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/hibiken/asynq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/page"
	"github.com/gatework/netops/v2/evidence"
)

// Errors returned by the deploy package.
var (
	ErrDisabled        = apperr.New(apperr.KindUnavailable, "deploy.disabled", "配置下发未启用")
	ErrNotFound        = apperr.New(apperr.KindNotFound, "deploy.not_found", "下发任务不存在")
	ErrTargetNotFound  = apperr.New(apperr.KindNotFound, "deploy.target_not_found", "下发目标不存在")
	ErrConflict        = apperr.New(apperr.KindConflict, "deploy.version_conflict", "下发任务已被修改，请刷新后重试")
	ErrNotEditable     = apperr.New(apperr.KindConflict, "deploy.not_editable", "下发任务已开始，不能修改")
	ErrKeyReused       = apperr.New(apperr.KindConflict, "deploy.request_key_reused", "请求标识已用于不同内容")
	ErrScript          = apperr.New(apperr.KindInvalid, "deploy.script_invalid", "脚本无效")
	ErrTooLarge        = apperr.New(apperr.KindInvalid, "deploy.too_large", "目标或脚本超出限制")
	ErrProfileMismatch = apperr.New(apperr.KindConflict, "deploy.profile_mismatch", "设备连接画像已变化，请重新选择")
	ErrNothingToRetry  = apperr.New(apperr.KindConflict, "deploy.nothing_to_retry", "没有可以安全重试的目标")
	ErrNotCancellable  = apperr.New(apperr.KindConflict, "deploy.not_cancellable", "下发任务已结束")
)

// Config bounds deployments.
type Config struct {
	Enabled        bool
	TargetTimeout  time.Duration
	MaxTargets     int
	MaxScriptBytes int
}

// TargetInput is one device and its script.
type TargetInput struct {
	DeviceID        int64   `json:"deviceId" binding:"required,gt=0"`
	Script          string  `json:"script" binding:"required"`
	ExpectedProfile *string `json:"expectedProfile"`
}

// Input creates or edits a deployment. Without ScheduledAt it is a draft
// until executed.
type Input struct {
	template    *Template
	managed     *ManagedPlan
	RequestKey  string        `json:"requestKey" binding:"required,uuid"`
	Title       string        `json:"title" binding:"required,max=200"`
	ScheduledAt *time.Time    `json:"scheduledAt"`
	Targets     []TargetInput `json:"targets" binding:"required,min=1,dive"`
	Version     int64         `json:"version"`
}

// Filter selects deployments for a list.
type Filter struct {
	page.Query

	Keyword string `form:"keyword"`
	Status  Status `form:"status"`
	Mine    bool   `form:"mine"`
}

// Detail is a deployment with its targets (without output) and events.
type Detail struct {
	Deployment

	Targets []Target `json:"targets"`
	Events  []Event  `json:"events"`
}

// TargetDetail is one target with its full output and receipts.
type TargetDetail struct {
	Target

	Receipts []Receipt `json:"receipts"`
}

// Resolver checks that devices are ready for a write.
type Resolver interface {
	Resolve(ctx context.Context, deviceID int64, mode access.Mode) (access.Target, error)
}

// Service manages deployments.
type Service struct {
	reviewKind ManagedKind // immutable constraint for a domain review handler
	db         *gorm.DB
	tasks      *asynq.Client
	inspector  *asynq.Inspector
	resolver   Resolver
	cfg        Config
	now        func() time.Time
}

// NewService returns the deployment service.
func NewService(db *gorm.DB, tasks *asynq.Client, inspector *asynq.Inspector, resolver Resolver, cfg Config) *Service {
	return &Service{db: db, tasks: tasks, inspector: inspector, resolver: resolver, cfg: cfg, now: time.Now}
}

// Enabled reports whether the server permits deployment execution.
func (s *Service) Enabled() bool { return s.cfg.Enabled }

// Options describes the limits operators work within.
func (s *Service) Options() map[string]any {
	return map[string]any{
		"enabled": s.Enabled(), "maxTargets": s.cfg.MaxTargets,
		"maxScriptBytes": s.cfg.MaxScriptBytes, "targetTimeoutSeconds": int(s.cfg.TargetTimeout.Seconds()),
	}
}

// List returns one page of deployments, newest first.
func (s *Service) List(ctx context.Context, actor int64, f Filter) (page.Result[Deployment], error) {
	q := s.reviewRows(s.db.WithContext(ctx)).Model(&Deployment{})
	if f.Keyword != "" {
		q = q.Where("title ILIKE ?", database.Like(f.Keyword))
	}
	if f.Status != "" {
		q = q.Where("status = ?", f.Status)
	}
	if f.Mine {
		q = q.Where("created_by = ?", actor)
	}
	res, err := database.Paginate[Deployment](q.Order("id DESC"), f.Query)
	if err != nil {
		return page.Result[Deployment]{}, fmt.Errorf("deploy: list: %w", err)
	}
	return res, nil
}

// Get returns a deployment with its targets and events.
func (s *Service) Get(ctx context.Context, id int64) (Detail, error) {
	d, err := s.load(s.db.WithContext(ctx), id)
	if err != nil {
		return Detail{}, err
	}
	out := Detail{Deployment: d}
	db := s.db.WithContext(ctx)
	if err := db.Omit("output").Where("deployment_id = ?", id).Order("id").Find(&out.Targets).Error; err != nil {
		return Detail{}, fmt.Errorf("deploy: targets %d: %w", id, err)
	}
	if err := db.Where("deployment_id = ?", id).Order("id").Find(&out.Events).Error; err != nil {
		return Detail{}, fmt.Errorf("deploy: events %d: %w", id, err)
	}
	return out, nil
}

// TargetReference locates the reviewed deployment from a device lease holder.
func (s *Service) TargetReference(ctx context.Context, deviceID, targetID int64) (int64, error) {
	var target Target
	err := s.db.WithContext(ctx).Select("deployment_id").Take(&target, "id = ? AND device_id = ?", targetID, deviceID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return 0, ErrTargetNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("deploy: device target %d: %w", targetID, err)
	}
	return target.DeploymentID, nil
}

// Target returns one target with its output and receipts.
func (s *Service) Target(ctx context.Context, deploymentID, targetID int64) (TargetDetail, error) {
	var out TargetDetail
	db := s.db.WithContext(ctx)
	target := db.Where("id = ? AND deployment_id = ?", targetID, deploymentID)
	if s.reviewKind != "" {
		parents := s.reviewRows(db).Model(&Deployment{}).Select("id")
		target = target.Where("deployment_id IN (?)", parents)
	}
	err := target.Take(&out.Target).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return TargetDetail{}, ErrTargetNotFound
	}
	if err != nil {
		return TargetDetail{}, fmt.Errorf("deploy: target %d: %w", targetID, err)
	}
	if err := db.Where("target_id = ?", targetID).Order("step").Find(&out.Receipts).Error; err != nil {
		return TargetDetail{}, fmt.Errorf("deploy: receipts %d: %w", targetID, err)
	}
	return out, nil
}

// Create records a deployment. Repeating a request with the same key and
// content returns the deployment created the first time.
func (s *Service) Create(ctx context.Context, actor int64, in Input) (Deployment, error) {
	// A reviewed FireMon draft records evidence only. Execute checks the live execution switch.
	if !s.Enabled() && (in.managed == nil || in.managed.Kind != ManagedFiremonPolicy) {
		return Deployment{}, ErrDisabled
	}
	hash := payloadHash(in)
	var prior Deployment
	err := s.db.WithContext(ctx).Take(&prior, "created_by = ? AND request_key = ?", actor, in.RequestKey).Error
	switch {
	case err == nil && prior.PayloadHash == hash:
		return prior, nil
	case err == nil:
		return Deployment{}, ErrKeyReused
	case !errors.Is(err, gorm.ErrRecordNotFound):
		return Deployment{}, fmt.Errorf("deploy: find request: %w", err)
	}
	targets, err := s.prepare(ctx, in.Targets, in.template)
	if err != nil {
		return Deployment{}, err
	}
	d := Deployment{
		Risk: "high", Title: in.Title, Status: statusFor(in.ScheduledAt), RequestKey: in.RequestKey, PayloadHash: hash,
		ScheduledAt: in.ScheduledAt, TargetCount: len(targets), Version: 1, CreatedBy: actor, UpdatedBy: &actor,
	}
	if in.template != nil {
		d.TemplateID = in.template.ID
		d.Risk = in.template.Risk
	}
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if in.managed != nil {
			d.RetryOfID = in.managed.RetryOfID
		}
		if in.managed != nil && in.managed.SourceOrderID != nil {
			var source Deployment
			lookup := tx.Clauses(clause.Locking{Strength: "SHARE"}).Where("id = ? AND created_by = ? AND template_id = ? AND status = ?", *in.managed.SourceOrderID, actor, ManagedFiremonPolicy, StatusReturned).Select("id").Take(&source)
			if errors.Is(lookup.Error, gorm.ErrRecordNotFound) {
				return ErrNotFound
			}
			if lookup.Error != nil {
				return fmt.Errorf("deploy: check returned order: %w", lookup.Error)
			}
			d.SourceOrderID = &source.ID
		}
		if err := tx.Create(&d).Error; err != nil {
			if database.IsDuplicate(err) {
				return ErrKeyReused.WithMessage("请求正在处理，请刷新后重试")
			}
			return fmt.Errorf("deploy: create: %w", err)
		}
		return insertTargets(tx, d.ID, targets, actor, "create", in.managed)
	})
	if err != nil {
		return Deployment{}, err
	}
	return d, nil
}

// Update replaces a draft or scheduled deployment's title, schedule and
// targets.
func (s *Service) Update(ctx context.Context, actor, id int64, in Input) (Deployment, error) {
	targets, err := s.prepare(ctx, in.Targets, in.template)
	if err != nil {
		return Deployment{}, err
	}
	var d Deployment
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		cur, err := s.load(tx, id)
		if err != nil {
			return err
		}
		if !cur.Editable() || cur.TemplateID != "" {
			return ErrNotEditable
		}
		res := tx.Model(&Deployment{}).Where("id = ? AND version = ?", id, in.Version).Updates(map[string]any{
			"title": in.Title, "status": statusFor(in.ScheduledAt), "scheduled_at": in.ScheduledAt,
			"approved_by": nil, "window_start": nil, "window_end": nil,
			"target_count": len(targets), "version": gorm.Expr("version + 1"),
			"updated_by": actor, "updated_at": s.now(),
		})
		if err := database.Affected(res, ErrConflict); err != nil {
			return err
		}
		if err := tx.Where("deployment_id = ?", id).Delete(&Target{}).Error; err != nil {
			return fmt.Errorf("deploy: replace targets: %w", err)
		}
		if err := insertTargets(tx, id, targets, actor, "edit", nil); err != nil {
			return err
		}
		d, err = s.load(tx, id)
		return err
	})
	if err != nil {
		return Deployment{}, err
	}
	return d, nil
}

// Execute queues a draft or scheduled deployment now.
func (s *Service) Execute(ctx context.Context, actor, id, version int64) error {
	if !s.Enabled() {
		if s.reviewKind != "" {
			if _, err := s.load(s.db.WithContext(ctx).Select("id"), id); err != nil {
				return err
			}
		}
		return ErrDisabled
	}
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		cur, err := s.load(tx, id)
		if err != nil {
			return err
		}
		if !cur.Editable() {
			return ErrNotEditable
		}
		if cur.Version != version {
			return ErrConflict
		}
		if !cur.inWindow(s.now()) {
			return errApprovalRequired
		}
		res := tx.Model(&Deployment{}).Where("id = ? AND version = ?", id, version).Updates(map[string]any{
			"status": StatusQueued, "version": gorm.Expr("version + 1"), "updated_at": s.now(),
		})
		if err := database.Affected(res, ErrConflict); err != nil {
			return err
		}
		return addEvent(tx, id, &actor, "execute", "")
	})
	if err != nil {
		return err
	}
	return s.enqueueTargets(ctx, id)
}

// Cancel stops a deployment: pending targets are cancelled at once and
// running ones are interrupted. A command already sent cannot be recalled.
func (s *Service) Cancel(ctx context.Context, actor, id int64) error {
	var running []int64
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		cur, err := s.load(tx.Clauses(clause.Locking{Strength: "UPDATE"}), id)
		if err != nil {
			return err
		}
		if !slices.Contains([]Status{StatusDraft, StatusScheduled, StatusQueued, StatusRunning}, cur.Status) {
			return ErrNotCancellable
		}
		if err := tx.Model(&Deployment{}).Where("id = ?", id).Updates(map[string]any{
			"cancel_requested": true, "version": gorm.Expr("version + 1"), "updated_by": actor, "updated_at": s.now(),
		}).Error; err != nil {
			return fmt.Errorf("deploy: cancel %d: %w", id, err)
		}
		if err := tx.Model(&Target{}).Where("deployment_id = ? AND status IN ? AND NOT attempted", id, []TargetStatus{TargetPending, TargetRunning}).
			Updates(map[string]any{"status": TargetCancelled, "error_code": "cancelled", "finished_at": s.now()}).Error; err != nil {
			return fmt.Errorf("deploy: cancel targets %d: %w", id, err)
		}
		if err := tx.Model(&Target{}).Where("deployment_id = ? AND status = ?", id, TargetRunning).
			Pluck("id", &running).Error; err != nil {
			return fmt.Errorf("deploy: running targets %d: %w", id, err)
		}
		if err := addEvent(tx, id, &actor, "cancel", ""); err != nil {
			return err
		}
		return settle(tx, id, s.now())
	})
	if err != nil {
		return err
	}
	for _, t := range running {
		// The task may have finished in the meantime; that is not an error.
		_ = s.inspector.CancelProcessing(targetTaskID(t))
	}
	return nil
}

// Retry creates a new draft deployment of the targets that failed before
// anything was written. Uncertain targets are never retried.
func (s *Service) Retry(ctx context.Context, actor, id int64, requestKey string) (Deployment, error) {
	if !s.Enabled() {
		return Deployment{}, ErrDisabled
	}
	src, err := s.Get(ctx, id)
	if err != nil {
		return Deployment{}, err
	}
	if ManagedKind(src.TemplateID).valid() {
		return Deployment{}, ErrNothingToRetry.WithMessage("请从当前业务记录重新生成变更草稿")
	}
	var in []TargetInput
	for _, t := range src.Targets {
		if t.Status == TargetFailed && !t.Attempted {
			profile := t.Profile
			var full Target
			if err := s.db.WithContext(ctx).Select("script").Take(&full, t.ID).Error; err != nil {
				return Deployment{}, fmt.Errorf("deploy: load script %d: %w", t.ID, err)
			}
			in = append(in, TargetInput{DeviceID: t.DeviceID, Script: full.Script, ExpectedProfile: &profile})
		}
	}
	if len(in) == 0 {
		return Deployment{}, ErrNothingToRetry
	}
	var tpl *Template
	for _, t := range templates {
		if t.ID == src.TemplateID {
			tpl = &t
			break
		}
	}
	d, err := s.Create(ctx, actor, Input{template: tpl, RequestKey: requestKey, Title: src.Title + "（重试）", Targets: in})
	if err != nil {
		return Deployment{}, err
	}
	if err := s.db.WithContext(ctx).Model(&Deployment{}).Where("id = ?", d.ID).Update("retry_of_id", id).Error; err != nil {
		return Deployment{}, fmt.Errorf("deploy: link retry: %w", err)
	}
	return s.load(s.db.WithContext(ctx), d.ID)
}

// prepared is a validated target ready to insert.
type prepared struct {
	in      TargetInput
	target  access.Target
	sum     string
	command int
}

// prepare validates scripts and resolves every device for a write.
func (s *Service) prepare(ctx context.Context, in []TargetInput, tpl *Template) ([]prepared, error) {
	if len(in) > s.cfg.MaxTargets {
		return nil, ErrTooLarge.WithMessage(fmt.Sprintf("一次最多下发 %d 台设备", s.cfg.MaxTargets))
	}
	seen := map[int64]bool{}
	out := make([]prepared, 0, len(in))
	for _, t := range in {
		if seen[t.DeviceID] {
			return nil, ErrScript.WithMessage(fmt.Sprintf("设备 %d 重复", t.DeviceID))
		}
		seen[t.DeviceID] = true
		if len(t.Script) > s.cfg.MaxScriptBytes {
			return nil, ErrTooLarge.WithMessage(fmt.Sprintf("设备 %d 的脚本超过 %d 字节", t.DeviceID, s.cfg.MaxScriptBytes))
		}
		script, err := access.ParseScript(t.Script)
		if err != nil || len(script) == 0 {
			return nil, ErrScript.WithMessage(fmt.Sprintf("设备 %d 的脚本无效或为空", t.DeviceID))
		}
		target, err := s.resolver.Resolve(ctx, t.DeviceID, access.ModeWrite)
		if err != nil {
			return nil, fmt.Errorf("deploy: device %d: %w", t.DeviceID, err)
		}
		if !tpl.accepts(target.Profile) {
			return nil, errTemplate
		}
		if t.ExpectedProfile != nil && *t.ExpectedProfile != target.Profile {
			return nil, ErrProfileMismatch
		}
		sum := evidence.DigestString(t.Script)
		out = append(out, prepared{in: t, target: target, sum: string(sum), command: len(script)})
	}
	return out, nil
}

func (s *Service) reviewRows(db *gorm.DB) *gorm.DB {
	if s.reviewKind != "" {
		return db.Where("template_id = ?", s.reviewKind)
	}
	return db
}

func (s *Service) load(db *gorm.DB, id int64) (Deployment, error) {
	var d Deployment
	err := s.reviewRows(db).Take(&d, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Deployment{}, ErrNotFound
	}
	if err != nil {
		return Deployment{}, fmt.Errorf("deploy: load %d: %w", id, err)
	}
	return d, nil
}

func insertTargets(tx *gorm.DB, deploymentID int64, targets []prepared, actor int64, action string, managed *ManagedPlan) error {
	rows := make([]Target, 0, len(targets))
	for _, p := range targets {
		d := p.target.Device
		rows = append(rows, Target{
			IdentitySnapshot: p.target.Identity(), Managed: managed, DeploymentID: deploymentID, DeviceID: d.ID, DeviceIP: d.IP, DeviceName: d.Name,
			DeviceVendor: d.Vendor, DeviceModel: d.Model, Profile: p.target.Profile,
			Script: p.in.Script, ScriptSHA256: p.sum, CommandCount: p.command, Status: TargetPending,
		})
	}
	if err := tx.Create(&rows).Error; err != nil {
		return fmt.Errorf("deploy: insert targets: %w", err)
	}
	return addEvent(tx, deploymentID, &actor, action, fmt.Sprintf("%d targets", len(rows)))
}

func addEvent(tx *gorm.DB, deploymentID int64, actor *int64, action, detail string) error {
	if err := tx.Create(&Event{DeploymentID: deploymentID, ActorID: actor, Action: action, Detail: detail}).Error; err != nil {
		return fmt.Errorf("deploy: record event: %w", err)
	}
	return nil
}

func statusFor(at *time.Time) Status {
	if at != nil {
		return StatusScheduled
	}
	return StatusDraft
}

// payloadHash fingerprints the content of a request, independent of its
// key and version.
func payloadHash(in Input) string {
	templateID := ""
	if in.template != nil {
		templateID = in.template.ID
	}
	b, _ := json.Marshal(struct { //nolint:errchkjson // plain strings, ints and times always encode
		Title       string
		ScheduledAt *time.Time
		Targets     []TargetInput
		Managed     *ManagedPlan
		TemplateID  string
	}{in.Title, in.ScheduledAt, in.Targets, in.managed, templateID})
	return string(evidence.DigestOf(b))
}

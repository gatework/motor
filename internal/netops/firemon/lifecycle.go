package firemon

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/hibiken/asynq"

	fm "github.com/gatework/firemon"
	"github.com/gatework/firemon/converge"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/migrate"
	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/page"
	"github.com/gatework/motor/internal/platform/task"
)

const (
	lifecycleConvergence = "convergence"
	lifecycleCleanup     = "cleanup"
	lifecycleRisk        = "risk"
	lifecycleMigration   = "migration"
	typeLifecycle        = "firemon:lifecycle"
)

var (
	errLifecycleNotFound = apperr.New(apperr.KindNotFound, "firemon.lifecycle_not_found", "防火墙任务不存在")
	errLifecycleInput    = apperr.New(apperr.KindInvalid, "firemon.lifecycle_input", "请选择有效的任务参数和完整快照")
	errCleanupPlan       = apperr.New(apperr.KindInvalid, "firemon.cleanup_plan", "无法为选中的发现生成收敛方案")
	errMigrationPlan     = apperr.New(apperr.KindInvalid, "firemon.migration_plan", "无法生成迁移方案，请检查厂商和映射")
)

// LifecycleJob is an offline review or translation of a pinned snapshot.
type LifecycleJob struct {
	ID          int64           `json:"id"`
	SnapshotID  int64           `json:"snapshotId"`
	Kind        string          `json:"kind"`
	Status      JobStatus       `json:"status"`
	RequestKey  string          `json:"-"`
	PayloadHash string          `json:"-"`
	Input       json.RawMessage `json:"-"`
	Result      json.RawMessage `json:"result,omitempty"`
	ReviewID    int64           `json:"reviewId,omitempty" gorm:"-"`
	FindingIDs  []string        `json:"findingIds,omitempty" gorm:"-"`
	ErrorCode   string          `json:"errorCode"`
	CreatedBy   int64           `json:"-"`
	CreatedAt   time.Time       `json:"createdAt"`
	StartedAt   *time.Time      `json:"startedAt"`
	FinishedAt  *time.Time      `json:"finishedAt"`
}

// TableName implements gorm's tabler.
func (LifecycleJob) TableName() string { return "firemon_lifecycle_jobs" }

// LifecycleInput selects the work to run against the source snapshot.
type LifecycleInput struct {
	RequestKey      string          `json:"requestKey" binding:"required,uuid"`
	Kind            string          `json:"kind" binding:"required,oneof=convergence cleanup migration risk"`
	ReviewID        int64           `json:"reviewId"`
	FindingIDs      []string        `json:"findingIds" binding:"max=1000,dive,required,max=1024"`
	SettingsVersion int64           `json:"settingsVersion,omitempty"`
	TargetVendor    string          `json:"targetVendor" binding:"omitempty,oneof=hillstone paloalto"`
	Mapping         migrate.Mapping `json:"mapping"`
}

type lifecycleResult struct {
	Review         *converge.Report `json:"review,omitempty"`
	Baseline       string           `json:"baseline"`
	Verified       bool             `json:"verified"`
	Blocked        bool             `json:"blocked"`
	VerifyError    string           `json:"verifyError,omitempty"`
	Script         *design.Script   `json:"script,omitempty"`
	Items          []migrate.Item   `json:"items,omitempty"`
	DisabledDenies []string         `json:"disabledDenies,omitempty"`
	TargetVendor   string           `json:"targetVendor,omitempty"`
	Mapping        *migrate.Mapping `json:"mapping,omitempty"`
}

func lifecycleTask(id int64) enqueueSpec {
	return enqueueSpec{typ: typeLifecycle, taskID: fmt.Sprintf("firemon-lifecycle-%d", id), queue: task.QueueAnalysis, id: id}
}

// CreateLifecycleJob records and queues an offline job.
func (s *Service) CreateLifecycleJob(ctx context.Context, actor, snapshotID int64, in LifecycleInput) (LifecycleJob, error) {
	snap, err := s.Snapshot(ctx, snapshotID)
	if err != nil {
		return LifecycleJob{}, err
	}
	inst, err := s.instance(ctx, s.db, snap.InstanceID)
	if err != nil {
		return LifecycleJob{}, err
	}
	if inst.ArchivedAt != nil {
		return LifecycleJob{}, ErrArchived
	}
	if !snap.usesCurrentParser() {
		return LifecycleJob{}, errLifecycleInput.WithMessage("此快照使用旧版解析器，请重新导入或采集后发起新审阅")
	}
	if !snap.Complete {
		return LifecycleJob{}, errLifecycleInput
	}
	var settings *RiskSettings
	switch in.Kind {
	case lifecycleRisk:
		current, err := riskSettings(s.db.WithContext(ctx), snap.InstanceID)
		if err != nil {
			return LifecycleJob{}, err
		}
		if current.Version != in.SettingsVersion {
			return LifecycleJob{}, errRiskBasis
		}
		settings = &current
	case lifecycleConvergence:
	case lifecycleCleanup:
		review, err := s.LifecycleJob(ctx, actor, in.ReviewID)
		if err != nil {
			return LifecycleJob{}, err
		}
		if review.SnapshotID != snapshotID || review.Kind != lifecycleConvergence || review.Status != JobSucceeded || len(in.FindingIDs) == 0 {
			return LifecycleJob{}, errLifecycleInput
		}
		in.FindingIDs = uniqueSorted(in.FindingIDs)
		if len(in.FindingIDs) == 0 {
			return LifecycleJob{}, errLifecycleInput
		}
	case lifecycleMigration:
		if in.TargetVendor == snap.Vendor || !validMigrationMapping(in.Mapping) ||
			(in.TargetVendor != "hillstone" && in.TargetVendor != "paloalto") {
			return LifecycleJob{}, errLifecycleInput
		}
	default:
		return LifecycleJob{}, errLifecycleInput
	}
	hash := hashOf(struct {
		SnapshotID int64
		Input      LifecycleInput
	}{snapshotID, in})
	if p, err := prior[LifecycleJob](ctx, s.db, actor, in.RequestKey, hash); err != nil {
		return LifecycleJob{}, err
	} else if p != nil {
		return s.enqueueLifecycle(ctx, *p)
	}
	job := LifecycleJob{
		SnapshotID: snapshotID, Kind: in.Kind, Status: JobQueued,
		RequestKey: in.RequestKey, PayloadHash: hash, Input: mustJSON(riskLifecycleInput{LifecycleInput: in, RiskSettings: settings}), CreatedBy: actor,
	}
	if err := s.db.WithContext(ctx).Create(&job).Error; err != nil {
		if earlier, lookupErr := prior[LifecycleJob](ctx, s.db, actor, in.RequestKey, hash); lookupErr != nil {
			return LifecycleJob{}, lookupErr
		} else if earlier != nil {
			return s.enqueueLifecycle(ctx, *earlier)
		}
		return LifecycleJob{}, writeError(err, ErrKeyReused, ErrSnapshotNotFound, "create lifecycle job")
	}
	return s.enqueueLifecycle(ctx, job)
}

func (s *Service) enqueueLifecycle(ctx context.Context, job LifecycleJob) (LifecycleJob, error) {
	if job.Status != JobQueued {
		return job, nil
	}
	return job, s.enqueue(ctx, lifecycleTask(job.ID))
}

// LifecycleJobs returns the operator's jobs for the snapshot without their results.
func (s *Service) LifecycleJobs(ctx context.Context, actor, snapshotID int64, q page.Query) (page.Result[LifecycleJob], error) {
	return s.lifecycleJobs(ctx, actor, snapshotID, q, "")
}

func (s *Service) lifecycleJobs(ctx context.Context, actor, snapshotID int64, q page.Query, kind string) (page.Result[LifecycleJob], error) {
	db := s.db.WithContext(ctx).Model(&LifecycleJob{}).Omit("input", "result").
		Where("created_by = ? AND snapshot_id = ? AND kind <> ?", actor, snapshotID, lifecycleRisk).Order("id DESC")
	if kind != "" {
		db = db.Where("kind = ?", kind)
	}
	result, err := database.Paginate[LifecycleJob](db, q)
	if err != nil {
		return page.Result[LifecycleJob]{}, fmt.Errorf("firemon: list lifecycle jobs: %w", err)
	}
	return result, nil
}

// LifecycleJob returns one job and its result to its creator.
func (s *Service) LifecycleJob(ctx context.Context, actor, id int64) (LifecycleJob, error) {
	var job LifecycleJob
	if err := s.db.WithContext(ctx).Take(&job, "id = ? AND created_by = ?", id, actor).Error; err != nil {
		return LifecycleJob{}, notFound(err, errLifecycleNotFound, "load lifecycle job")
	}
	if job.Kind == lifecycleCleanup {
		var input LifecycleInput
		if err := json.Unmarshal(job.Input, &input); err != nil {
			return LifecycleJob{}, fmt.Errorf("firemon: decode cleanup selection: %w", err)
		}
		job.ReviewID, job.FindingIDs = input.ReviewID, input.FindingIDs
	}
	job.Input = nil
	return job, nil
}

// CancelLifecycleJob cancels one of the operator's offline jobs.
func (s *Service) CancelLifecycleJob(ctx context.Context, actor, id int64) error {
	if _, err := s.LifecycleJob(ctx, actor, id); err != nil {
		return err
	}
	return s.cancelJob(ctx, &LifecycleJob{}, id, lifecycleTask(id).taskID)
}

func (r *Runner) lifecycleTask(ctx context.Context, t *asynq.Task) error {
	return r.executeJob(ctx, t, &LifecycleJob{}, r.runLifecycle)
}

func (r *Runner) runLifecycle(ctx context.Context, id int64) (map[string]any, error) {
	var job LifecycleJob
	if err := r.svc.db.WithContext(ctx).Take(&job, id).Error; err != nil {
		return nil, err
	}
	snap, err := r.svc.Snapshot(ctx, job.SnapshotID)
	if err != nil {
		return nil, err
	}
	fw, err := r.store.Load(ctx, snap.Revision)
	if err != nil {
		return nil, err
	}
	if !snap.Complete || fw.Fingerprint() != snap.SemanticDigest {
		return nil, errLifecycleInput
	}
	var stored riskLifecycleInput
	if err := json.Unmarshal(job.Input, &stored); err != nil {
		return nil, err
	}
	input := stored.LifecycleInput
	if job.Kind == lifecycleRisk {
		if stored.RiskSettings == nil {
			return nil, errRiskBasis
		}
		result, err := scanRisk(ctx, fw, *stored.RiskSettings)
		if err != nil {
			return nil, err
		}
		if err := r.indexRiskRules(ctx, snap.ID, result.Findings); err != nil {
			return nil, err
		}
		return map[string]any{"result": mustJSON(result)}, nil
	}
	at := job.CreatedAt
	if job.Kind == lifecycleCleanup {
		review, err := r.svc.LifecycleJob(ctx, job.CreatedBy, input.ReviewID)
		if err != nil {
			return nil, err
		}
		if review.SnapshotID != job.SnapshotID || review.Kind != lifecycleConvergence || review.Status != JobSucceeded {
			return nil, errLifecycleInput
		}
		at = review.CreatedAt
	}
	result, err := offlineResult(fw, input, at)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	return map[string]any{"result": mustJSON(result)}, nil
}

func offlineResult(fw *fm.Firewall, in LifecycleInput, at time.Time) (lifecycleResult, error) {
	result := lifecycleResult{Baseline: fw.Fingerprint()}
	now := func() time.Time { return at }
	switch in.Kind {
	case lifecycleConvergence:
		report := converge.Analyze(fw, converge.Options{Now: now})
		result.Review = &report
	case lifecycleCleanup:
		if len(in.FindingIDs) == 0 {
			return lifecycleResult{}, errLifecycleInput
		}
		report := converge.Analyze(fw, converge.Options{Now: now})
		p, err := platformOf(fw.Vendor(), parse.Limits{})
		if err != nil {
			return lifecycleResult{}, err
		}
		plan, err := converge.Plan(fw, report, converge.Selection{IDs: in.FindingIDs}, converge.PlanOptions{Now: now, Naming: p.Naming})
		if err != nil {
			return lifecycleResult{}, errCleanupPlan
		}
		result.Verified, result.Blocked, result.VerifyError = plan.Verified, !plan.Verified, plan.VerifyError
		if plan.Verified {
			if err := result.render(fw.Vendor(), plan); err != nil {
				return lifecycleResult{}, errCleanupPlan
			}
		}
	case lifecycleMigration:
		return translateSnapshot(fw, in)
	default:
		return lifecycleResult{}, errLifecycleInput
	}
	return result, nil
}

func (r *lifecycleResult) render(vendor fm.Vendor, plan *design.Plan) error {
	script, err := renderPlan(vendor, plan)
	if err != nil {
		return err
	}
	r.Script = &script
	return nil
}

func validMigrationMapping(m migrate.Mapping) bool {
	for _, group := range []map[string]string{m.Zones, m.Interfaces, m.VirtualRouters, m.Services, m.Applications} {
		if len(group) > 1000 {
			return false
		}
		for from, to := range group {
			if from == "" || to == "" || len(from) > 256 || len(to) > 256 {
				return false
			}
		}
	}
	return true
}

func translateSnapshot(fw *fm.Firewall, in LifecycleInput) (lifecycleResult, error) {
	v, err := vendorOf(in.TargetVendor)
	if err != nil {
		return lifecycleResult{}, errLifecycleInput
	}
	p, err := platformOf(v, parse.Limits{})
	if err != nil || v == fw.Vendor() {
		return lifecycleResult{}, errMigrationPlan
	}
	// The target parses what it renders, so the translation is checked by
	// reading it back.
	target, err := p.MigrationTarget()
	if err != nil {
		return lifecycleResult{}, errMigrationPlan
	}
	report, err := migrate.Translate(fw.Config(), in.Mapping, target)
	if err != nil {
		return lifecycleResult{}, errMigrationPlan
	}
	result := lifecycleResult{
		Baseline: fw.Fingerprint(), Items: report.Items, DisabledDenies: report.DisabledDenies,
		Verified: report.Plan.Verified, VerifyError: report.Plan.VerifyError,
		Blocked: len(report.DisabledDenies) > 0, TargetVendor: in.TargetVendor, Mapping: &in.Mapping,
	}
	if !result.Blocked {
		if err := result.render(target.Vendor, report.Plan); err != nil {
			result.Blocked = true
			result.VerifyError = errMigrationPlan.Message
		}
	}
	return result, nil
}

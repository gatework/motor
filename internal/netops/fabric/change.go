package fabric

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/hibiken/asynq"
	"gorm.io/gorm"

	sdk "github.com/gatework/fabric"
	"github.com/gatework/fabric/review"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/page"
	"github.com/gatework/motor/internal/platform/task"
	"github.com/gatework/netops/v2/evidence"
)

// ChangeInput previews a change: the targets must be listed and all
// ready. Repeating a request key with the same content returns the change
// it created.
type ChangeInput struct {
	ChangeSpec

	RequestKey string `json:"requestKey" binding:"required,uuid"`
}

// ChangeDetail is a change with its targets and their receipts.
type ChangeDetail struct {
	Change

	Targets []ChangeTargetDetail `json:"targets"`
}

// ChangeTargetDetail is one target with its receipts.
type ChangeTargetDetail struct {
	ChangeTarget

	Receipts []Receipt `json:"receipts"`
}

// CreateChange records a draft change whose every target is ready, with
// its immutable plans. Nothing is sent to a device until it is executed.
func (s *Service) CreateChange(ctx context.Context, actor, fabricID int64, in ChangeInput) (ChangeDetail, error) {
	if len(in.TargetDeviceIDs) == 0 {
		return ChangeDetail{}, ErrTargets.WithMessage("必须明确选择目标设备")
	}
	hash, err := specHash(fabricID, in.ChangeSpec)
	if err != nil {
		return ChangeDetail{}, err
	}
	var prior Change
	err = s.db.WithContext(ctx).Take(&prior, "created_by = ? AND request_key = ?", actor, in.RequestKey).Error
	switch {
	case err == nil && prior.PayloadHash == hash:
		return s.Change(ctx, prior.ID)
	case err == nil:
		return ChangeDetail{}, ErrKeyReused
	case !errors.Is(err, gorm.ErrRecordNotFound):
		return ChangeDetail{}, fmt.Errorf("fabric: find change request: %w", err)
	}
	if err := checkReviewBarrier(s.db.WithContext(ctx), fabricID, in.VNI, time.Time{}); err != nil {
		return ChangeDetail{}, err
	}
	cands, err := s.plan(ctx, fabricID, in.ChangeSpec)
	if err != nil {
		return ChangeDetail{}, err
	}
	var refused []string
	for _, c := range cands {
		if c.group != groupReady {
			refused = append(refused, fmt.Sprintf("%s(%s)", nameOr(c), c.Reason))
		}
	}
	if len(refused) > 0 {
		return ChangeDetail{}, ErrTargetsNotReady.WithMessage("以下设备不能执行该变更: " + strings.Join(refused, ", "))
	}
	ch := Change{
		FabricID: fabricID, RequestKey: in.RequestKey, PayloadHash: hash, Kind: in.Kind, VNI: in.VNI,
		Direction: in.Direction, SourceDeviceID: &in.SourceDeviceID, Status: ChangeDraft, TargetCount: len(cands),
		Version: 1, CreatedBy: actor, CreatedAt: s.now(), UpdatedAt: s.now(),
	}
	rows := make([]ChangeTarget, 0, len(cands))
	for i, c := range cands {
		p := c.plan
		rows = append(rows, ChangeTarget{
			AssuranceScope: p.scope, DeviceID: p.device.ID, Position: i + 1, DeviceIP: p.device.IP, DeviceName: p.device.Name,
			Profile: p.profile, VLAN: p.vlan, Plan: string(p.plan), PlanSHA256: p.planSHA256,
			ExpectedFingerprint: p.fingerprint, Commands: p.commands, Rollback: p.rollback, Status: ChangeTargetPending,
		})
	}
	ch.ReviewDigest = reviewDigest(ch, rows)
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&ch).Error; err != nil {
			if database.IsDuplicate(err) {
				return ErrKeyReused.WithMessage("请求正在处理，请刷新后重试")
			}
			return fmt.Errorf("fabric: create change: %w", err)
		}
		for i := range rows {
			rows[i].ChangeID = ch.ID
		}
		if err := tx.Create(&rows).Error; err != nil {
			return fmt.Errorf("fabric: create change targets: %w", err)
		}
		return nil
	})
	if err != nil {
		return ChangeDetail{}, err
	}
	return s.Change(ctx, ch.ID)
}

// Changes returns one page of a fabric's changes, newest first.
func (s *Service) Changes(ctx context.Context, fabricID int64, q page.Query) (page.Result[Change], error) {
	return listHistory[Change](ctx, s, fabricID, q)
}

// ChangeForTarget locates a device's recorded change from its lease holder.
func (s *Service) ChangeForTarget(ctx context.Context, deviceID, targetID int64) (int64, error) {
	var target ChangeTarget
	err := s.db.WithContext(ctx).Select("change_id").Take(&target, "id = ? AND device_id = ?", targetID, deviceID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return 0, ErrChangeNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("fabric: device change target %d: %w", targetID, err)
	}
	return target.ChangeID, nil
}

// Change returns a change with its targets and receipts.
func (s *Service) Change(ctx context.Context, id int64) (ChangeDetail, error) {
	ch, err := s.loadChange(s.db.WithContext(ctx), id)
	if err != nil {
		return ChangeDetail{}, err
	}
	db := s.db.WithContext(ctx)
	var targets []ChangeTarget
	if err := db.Where("change_id = ?", id).Order("position").Find(&targets).Error; err != nil {
		return ChangeDetail{}, fmt.Errorf("fabric: change targets %d: %w", id, err)
	}
	ids := make([]int64, 0, len(targets))
	for _, t := range targets {
		ids = append(ids, t.ID)
	}
	byTarget := make(map[int64][]Receipt, len(targets))
	if len(ids) > 0 {
		var receipts []Receipt
		if err := db.Where("target_id IN ?", ids).Order("target_id, step").Find(&receipts).Error; err != nil {
			return ChangeDetail{}, fmt.Errorf("fabric: change receipts %d: %w", id, err)
		}
		for _, r := range receipts {
			byTarget[r.TargetID] = append(byTarget[r.TargetID], r)
		}
	}
	out := ChangeDetail{Change: ch, Targets: make([]ChangeTargetDetail, 0, len(targets))}
	for _, t := range targets {
		receipts := byTarget[t.ID]
		if receipts == nil {
			receipts = []Receipt{}
		}
		out.Targets = append(out.Targets, ChangeTargetDetail{ChangeTarget: t, Receipts: receipts})
	}
	return out, nil
}

// ExecuteChange queues a draft change at its version.
func (s *Service) ExecuteChange(ctx context.Context, actor, id, version int64) error {
	if !s.cfg.ChangesEnabled {
		return ErrChangesDisabled
	}
	var ch Change
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		cur, err := s.loadChange(tx, id)
		if err != nil {
			return err
		}
		if cur.Status != ChangeDraft {
			return ErrChangeNotDraft
		}
		if cur.Version != version {
			return ErrChangeConflict
		}
		now := s.now()
		if !cur.approvedAt(now) {
			return errWindow
		}
		if err := verifyDraftPlans(tx, cur); err != nil {
			return err
		}
		res := tx.Model(&Change{}).Where("id = ? AND version = ? AND status = ?", id, version, ChangeDraft).Updates(map[string]any{
			"status": ChangeQueued, "executed_by": actor, "version": gorm.Expr("version + 1"), "updated_at": now,
		})
		if err := database.Affected(res, ErrChangeConflict); err != nil {
			return err
		}
		ch, err = s.loadChange(tx, id)
		return err
	})
	if err != nil {
		return err
	}
	return s.enqueueChange(ctx, ch)
}

// verifyDraftPlans rejects stale previews while retaining their history.
func verifyDraftPlans(db *gorm.DB, ch Change) error {
	if err := checkReviewBarrier(db, ch.FabricID, ch.VNI, ch.CreatedAt); err != nil {
		return err
	}
	var targets []ChangeTarget
	if err := db.Where("change_id = ?", ch.ID).Order("position").Find(&targets).Error; err != nil {
		return fmt.Errorf("fabric: load plans for change %d: %w", ch.ID, err)
	}
	if ch.ReviewDigest == "" || ch.ReviewDigest != reviewDigest(ch, targets) {
		return errPlanUnavailable
	}
	if err := verifyStoredPlans(ch, targets); err != nil {
		return err
	}
	for _, tg := range targets {
		if err := tg.AssuranceScope.requireOwner(db); err != nil {
			return err
		}
	}
	return nil
}

func verifyStoredPlans(ch Change, targets []ChangeTarget) error {
	if len(targets) == 0 || len(targets) != ch.TargetCount || ch.SourceDeviceID == nil || *ch.SourceDeviceID <= 0 || ch.Direction != "" {
		return errPlanUnavailable
	}
	spec := ChangeSpec{RequiredPorts: targets[0].AssuranceScope.RequiredPorts, Kind: ch.Kind, VNI: ch.VNI, SourceDeviceID: *ch.SourceDeviceID}
	seen := map[int64]bool{}
	for i, tg := range targets {
		if tg.ChangeID != ch.ID || tg.Position != i+1 || tg.Status != ChangeTargetPending || tg.Attempted || seen[tg.DeviceID] ||
			tg.VLAN < 1 || tg.VLAN > int(sdk.MaxVLAN) || ch.VNI < 1 || ch.VNI > int(sdk.MaxVNI) {
			return errPlanUnavailable
		}
		p, err := decodePlan(tg)
		if err != nil || !p.Matches(strconv.FormatInt(spec.SourceDeviceID, 10), review.Kind(ch.Kind), sdk.VNI(ch.VNI), sdk.VLAN(tg.VLAN)) {
			return errPlanUnavailable
		}
		scope := tg.AssuranceScope
		segment := p.Segment()
		if scope.ExecutionOwner != "motor" || scope.FabricID != ch.FabricID || scope.Target.ID != tg.DeviceID || scope.Source.ID != spec.SourceDeviceID ||
			scope.VNI != ch.VNI || scope.Region == "" || scope.Region != segment.Region || scope.VRF == "" || scope.VRF != segment.VRF {
			return errPlanUnavailable
		}
		spec.TargetDeviceIDs = append(spec.TargetDeviceIDs, tg.DeviceID)
		seen[tg.DeviceID] = true
	}
	hash, err := specHash(ch.FabricID, spec)
	if err != nil || hash != ch.PayloadHash {
		return errPlanUnavailable
	}
	return nil
}

// CancelChange stops a change. A draft or queued change is cancelled at
// once; a running one stops before its next target and its task is
// interrupted, which leaves a target being written uncertain.
func (s *Service) CancelChange(ctx context.Context, actor, id int64) error {
	running := false
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		cur, err := s.loadChange(tx, id)
		if err != nil {
			return err
		}
		now := s.now()
		switch cur.Status {
		case ChangeDraft, ChangeQueued:
			if err := tx.Model(&ChangeTarget{}).Where("change_id = ? AND status = ?", id, ChangeTargetPending).
				Updates(map[string]any{"status": ChangeTargetCancelled, "error_code": "cancelled", "finished_at": now}).Error; err != nil {
				return fmt.Errorf("fabric: cancel change targets %d: %w", id, err)
			}
		case ChangeRunning:
			running = true
		case ChangeSucceeded, ChangeFailed, ChangeUncertain, ChangeCancelled:
			return ErrChangeNotCancellable
		}
		if err := tx.Model(&Change{}).Where("id = ?", id).Updates(map[string]any{
			"cancel_requested": true, "executed_by": gorm.Expr("COALESCE(executed_by, ?)", actor),
			"version": gorm.Expr("version + 1"), "updated_at": now,
		}).Error; err != nil {
			return fmt.Errorf("fabric: cancel change %d: %w", id, err)
		}
		if running {
			return nil
		}
		return settleChange(tx, id, now)
	})
	if err != nil {
		return err
	}
	if running {
		// The task may have finished in the meantime; that is not an error.
		_ = s.cancel.CancelProcessing(changeTaskID(id))
	}
	return nil
}

func (s *Service) enqueueChange(ctx context.Context, ch Change) error {
	return s.enqueue(ctx, TypeChange, ch.ID,
		asynq.Queue(task.QueueCritical), asynq.MaxRetry(0), asynq.TaskID(changeTaskID(ch.ID)),
		asynq.Timeout(s.changeBudget(ch.TargetCount)))
}

// changeBudget is how long a change of n targets may run.
func (s *Service) changeBudget(n int) time.Duration {
	return time.Duration(max(n, 1))*(4*s.cfg.DeviceTimeout+s.assurance.Timeout()+time.Minute) + 5*time.Minute
}

func (s *Service) loadChange(db *gorm.DB, id int64) (Change, error) {
	var ch Change
	err := db.Take(&ch, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Change{}, ErrChangeNotFound
	}
	if err != nil {
		return Change{}, fmt.Errorf("fabric: load change %d: %w", id, err)
	}
	return ch, nil
}

// settleChange recomputes a change's counts and, once no target is
// pending or running, its final status.
func settleChange(tx *gorm.DB, id int64, now time.Time) error {
	var rows []struct {
		Status ChangeTargetStatus
		N      int
	}
	if err := tx.Model(&ChangeTarget{}).Select("status, count(*) AS n").Where("change_id = ?", id).
		Group("status").Scan(&rows).Error; err != nil {
		return fmt.Errorf("fabric: count change targets %d: %w", id, err)
	}
	c := map[ChangeTargetStatus]int{}
	total := 0
	for _, r := range rows {
		c[r.Status] = r.N
		total += r.N
	}
	update := map[string]any{
		"succeeded_count": c[ChangeTargetSucceeded], "failed_count": c[ChangeTargetFailed],
		"uncertain_count": c[ChangeTargetUncertain], "cancelled_count": c[ChangeTargetCancelled], "updated_at": now,
	}
	if c[ChangeTargetPending]+c[ChangeTargetRunning] == 0 && total > 0 {
		status := ChangeCancelled
		switch {
		case c[ChangeTargetUncertain] > 0:
			status = ChangeUncertain
		case c[ChangeTargetFailed] > 0:
			status = ChangeFailed
		case c[ChangeTargetSucceeded] == total:
			status = ChangeSucceeded
		}
		update["status"], update["finished_at"] = status, now
	}
	if err := tx.Model(&Change{}).Where("id = ?", id).Updates(update).Error; err != nil {
		return fmt.Errorf("fabric: settle change %d: %w", id, err)
	}
	return nil
}

// specHash fingerprints a change request independently of its key.
func specHash(fabricID int64, spec ChangeSpec) (string, error) {
	b, err := json.Marshal(struct {
		FabricID int64
		Spec     ChangeSpec
	}{fabricID, spec})
	if err != nil {
		return "", fmt.Errorf("fabric: hash change: %w", err)
	}
	return string(evidence.DigestOf(b)), nil
}

func nameOr(c Candidate) string {
	if c.Name != "" {
		return c.Name
	}
	return strconv.FormatInt(c.DeviceID, 10)
}

func changeTaskID(id int64) string { return "fabric-change-" + strconv.FormatInt(id, 10) }

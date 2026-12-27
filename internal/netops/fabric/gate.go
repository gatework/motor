package fabric

import (
	"context"
	"errors"
	"strconv"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	sdk "github.com/gatework/fabric"
	fabricdevice "github.com/gatework/fabric/device"
	"github.com/gatework/fabric/observation"
	"github.com/gatework/fabric/review"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/assurance"
	"github.com/gatework/motor/internal/platform/database"
)

func (s *Service) authorized(ctx context.Context, ch Change) bool {
	if !s.cfg.ChangesEnabled || !ch.approvedAt(s.now()) || ch.ExecutedBy == nil || ch.CancelRequested {
		return false
	}
	if s.allowed == nil {
		return false
	}
	for _, actor := range []struct {
		id   int64
		perm string
	}{{*ch.ExecutedBy, PermExecute}, {*ch.ApprovedBy, PermApprove}} {
		ok, err := s.allowed(ctx, actor.id, actor.perm)
		if err != nil || !ok {
			return false
		}
	}
	return true
}

// preflight checks every target before allowing any write. Sessions and
// leases here are read-only. The same checks run again at the write boundary.
func (r *Runner) preflight(ctx context.Context, ch Change) bool {
	var targets []ChangeTarget
	db := r.svc.db.WithContext(ctx)
	if !r.svc.authorized(ctx, ch) || db.Where("change_id = ?", ch.ID).Order("position").Find(&targets).Error != nil || len(targets) != ch.TargetCount {
		return false
	}
	for _, tg := range targets {
		detail := r.inspect(ctx, tg)
		if !r.recordCheck(ctx, tg, "preflight", detail) || detail.Result != assurance.Pass {
			return false
		}
	}
	return true
}

func (r *Runner) inspect(ctx context.Context, tg ChangeTarget) assurance.Report {
	scope := tg.AssuranceScope
	ctx, cancel := context.WithTimeout(ctx, 2*r.svc.cfg.DeviceTimeout)
	defer cancel()
	plan, err := decodePlan(tg)
	if err != nil || r.svc.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error { return r.svc.lockScope(tx, scope) }) != nil {
		return failureReport("scope_changed")
	}
	target, err := r.svc.resolver.Resolve(ctx, tg.DeviceID, access.ModeWrite)
	if err != nil || target.Identity() != scope.Target {
		return failureReport("device_changed")
	}
	holder := "fabric.preflight:" + strconv.FormatInt(tg.ID, 10)
	if err := r.leases.Acquire(ctx, tg.DeviceID, holder, 2*r.svc.cfg.DeviceTimeout+time.Minute); err != nil {
		return failureReport("device_busy")
	}
	var report assurance.Report
	err = r.withSource(ctx, tg, plan, func() error {
		return r.dial(ctx, target, func(ctx context.Context, c Conversation) error {
			_, report = r.before(ctx, c, tg, target, plan)
			return nil
		})
	})
	release := r.leases.Release(ctx, tg.DeviceID, holder, access.OutcomeKnown, "")
	if err != nil || release != nil {
		return failureReport("source_or_session_failed")
	}
	return report
}

func sourceHolder(id int64) string { return "fabric.source:" + strconv.FormatInt(id, 10) }

// withSource retains the standard leaf lease until intent has been recorded.
func (r *Runner) withSource(ctx context.Context, tg ChangeTarget, plan *review.Plan, fn func() error) error {
	scope := tg.AssuranceScope
	id := scope.Source.ID
	t, err := r.svc.resolver.Resolve(ctx, id, access.ModeRead)
	if err != nil || t.Identity() != scope.Source || t.Device.IdentityConflict {
		return errPlanUnavailable
	}
	holder := sourceHolder(tg.ID)
	if err := r.leases.Acquire(ctx, id, holder, 2*r.svc.cfg.DeviceTimeout+time.Minute); err != nil {
		return err
	}
	err = r.dial(ctx, t, func(ctx context.Context, c Conversation) error {
		sw := &fabricdevice.Switch{Identity: switchIdentity(t.Device, scope.Region)}
		if !readDimension(ctx, c, sw, fabricdevice.DimConfig).status.Complete() {
			return errConfigurationUnreadable
		}
		return review.CheckSource(ctx, plan, strconv.FormatInt(id, 10), sw)
	})
	if err == nil {
		err = fn()
	}
	return errors.Join(err, r.leases.Release(ctx, id, holder, access.OutcomeKnown, ""))
}

func (r *Runner) before(ctx context.Context, c Conversation, tg ChangeTarget, t access.Target, plan *review.Plan) (*fabricdevice.Switch, assurance.Report) {
	sw := &fabricdevice.Switch{Identity: switchIdentity(t.Device, tg.AssuranceScope.Region)}
	if !readDimension(ctx, c, sw, fabricdevice.DimConfig).status.Complete() || review.Precheck(ctx, plan, sw.Config) != nil {
		return nil, failureReport("configuration_drift")
	}
	if result, _ := health(ctx, c, tg, sw, nil); result != assurance.Pass {
		return nil, failureReport("runtime_unavailable")
	}
	report := r.svc.assurance.Check(ctx, t.Device, tg.AssuranceScope.Business, tg.domain(), time.Time{})
	if report.Result == assurance.Skipped {
		report.Result = assurance.Pass
	}
	return sw, report
}

func health(ctx context.Context, c Conversation, tg ChangeTarget, before, after *fabricdevice.Switch) (string, string) {
	sw := after
	if sw == nil {
		sw = before
	}
	for _, dim := range observation.HealthDimensions(sw.Config) {
		if !readDimension(ctx, c, sw, dim).status.Complete() {
			return assurance.Unknown, "incomplete_" + string(dim)
		}
	}
	lost, err := observation.VerifyHealth(before, after, sdk.VNI(tg.AssuranceScope.VNI), sdk.VLAN(tg.VLAN))
	if err != nil {
		return assurance.Unknown, "health_evidence_invalid"
	}
	if len(lost) > 0 {
		return assurance.Degraded, lost[0]
	}
	return assurance.Pass, ""
}

func (r *Runner) intent(ctx context.Context, tg ChangeTarget, report assurance.Report) error {
	return r.svc.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		lock := clause.Locking{Strength: "UPDATE"}
		var ch Change
		if err := tx.Clauses(lock).Take(&ch, tg.ChangeID).Error; err != nil {
			return err
		}
		if ch.Status != ChangeRunning || !r.svc.authorized(ctx, ch) {
			return errWindow
		}
		var targets []ChangeTarget
		if err := tx.Clauses(lock).Where("change_id = ?", ch.ID).Order("position").Find(&targets).Error; err != nil {
			return err
		}
		if !sameRevision(ch, targets, tg) {
			return errPlanUnavailable
		}
		if err := r.svc.lockScope(tx, tg.AssuranceScope); err != nil {
			return err
		}
		if err := r.checkLeases(tx, ch, tg); err != nil {
			return err
		}
		if !ch.approvedAt(r.svc.now()) || !r.svc.assurance.Fresh(report, r.svc.now()) {
			return errWindow
		}
		res := tx.Model(&ChangeTarget{}).Where("id = ? AND status = ? AND NOT attempted", tg.ID, ChangeTargetRunning).Update("attempted", true)
		if err := database.Affected(res, ErrChangeConflict); err != nil {
			return err
		}
		return invalidateObservations(tx, tg.AssuranceScope, r.svc.now())
	})
}

func sameRevision(ch Change, targets []ChangeTarget, tg ChangeTarget) bool {
	if ch.ReviewDigest == "" || ch.ReviewDigest != reviewDigest(ch, targets) || tg.Position < 1 || tg.Position > len(targets) {
		return false
	}
	row := targets[tg.Position-1]
	return row.ID == tg.ID && reviewDigest(ch, []ChangeTarget{row}) == reviewDigest(ch, []ChangeTarget{tg})
}

func (r *Runner) checkLeases(tx *gorm.DB, ch Change, tg ChangeTarget) error {
	lock := clause.Locking{Strength: "UPDATE"}
	var fabricLock access.FabricLock
	holder := "fabric.change:" + strconv.FormatInt(ch.ID, 10)
	if err := tx.Clauses(lock).Take(&fabricLock, "fabric_id = ? AND holder = ?", ch.FabricID, holder).Error; err != nil {
		return err
	}
	expiry := fabricLock.ExpiresAt
	for id, h := range map[int64]string{tg.DeviceID: changeTargetHolder(tg.ID), tg.AssuranceScope.Source.ID: sourceHolder(tg.ID)} {
		var lease access.Lease
		if err := tx.Clauses(lock).Take(&lease, "device_id = ? AND holder = ? AND state = ?", id, h, access.LeaseHeld).Error; err != nil {
			return err
		}
		if lease.ExpiresAt.Before(expiry) {
			expiry = lease.ExpiresAt
		}
	}
	if !expiry.After(r.svc.now()) {
		return access.ErrLeaseLost
	}
	return nil
}

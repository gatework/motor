package firemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"time"

	"github.com/hibiken/asynq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/net-connector/terminal"
	"github.com/gatework/netops/v2/parse"

	fm "github.com/gatework/firemon"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/page"
)

// CollectionInput asks to log in to, or capture from, a set of instances.
type CollectionInput struct {
	BatchKey    string `json:"batchKey,omitempty" binding:"omitempty,uuid"`
	retryOf     *int64
	attempt     int
	RequestKey  string         `json:"requestKey" binding:"required,uuid"`
	Kind        CollectionKind `json:"kind" binding:"required,oneof=login_test capture"`
	InstanceIDs []int64        `json:"instanceIds" binding:"required,min=1,dive,gt=0"`
}

// CollectionFilter selects collections for a list.
type CollectionFilter struct {
	page.Query

	Mine bool `form:"mine"`
}

// CollectionDetail is a collection with its targets.
type CollectionDetail struct {
	Collection

	Targets []CollectionTarget `json:"targets"`
}

// CreateCollection queues one read-only session per instance. Repeating a
// request with the same key and content returns the first collection.
func (s *Service) CreateCollection(ctx context.Context, actor int64, in CollectionInput) (Collection, error) {
	ids := slices.Clone(in.InstanceIDs)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if len(ids) > s.cfg.MaxCollectionTargets {
		return Collection{}, ErrTooManyTargets.WithMessage(fmt.Sprintf("一次最多采集 %d 台防火墙", s.cfg.MaxCollectionTargets))
	}
	hash := hashOf(struct {
		Kind     CollectionKind
		IDs      []int64
		BatchKey string `json:",omitempty"`
		RetryOf  *int64 `json:",omitempty"`
	}{in.Kind, ids, in.BatchKey, in.retryOf})
	if p, err := prior[Collection](ctx, s.db, actor, in.RequestKey, hash); err != nil {
		return Collection{}, err
	} else if p != nil {
		return *p, s.enqueuePending(ctx, p.ID)
	}

	c := Collection{BatchKey: in.BatchKey, RetryOf: in.retryOf, Attempt: max(1, in.attempt),
		Kind: in.Kind, Status: CollectionQueued, RequestKey: in.RequestKey, PayloadHash: hash,
		TargetCount: len(ids), CreatedBy: actor,
	}
	var targets []CollectionTarget
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var insts []Instance
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id IN ?", ids).Order("id").Find(&insts).Error; err != nil {
			return fmt.Errorf("firemon: collection instances: %w", err)
		}
		if len(insts) != len(ids) {
			return ErrInstanceNotFound
		}
		// A concurrent retry can finish between the initial lookup and the instance lock.
		if p, err := prior[Collection](ctx, tx, actor, in.RequestKey, hash); err != nil {
			return err
		} else if p != nil {
			c = *p
			return nil
		}
		if err := ensureCollectionAvailable(tx, in.Kind, ids); err != nil {
			return err
		}
		for _, inst := range insts {
			if inst.ArchivedAt != nil {
				return ErrArchived
			}
			if inst.DeviceID == nil {
				return ErrOfflineInstance
			}
		}
		if err := tx.Create(&c).Error; err != nil {
			return writeError(err, ErrKeyReused, nil, "create collection")
		}
		for _, i := range insts {
			targets = append(targets, CollectionTarget{CollectionID: c.ID, InstanceID: i.ID, DeviceID: *i.DeviceID, Status: TargetPending})
		}
		if err := tx.Create(&targets).Error; err != nil {
			return fmt.Errorf("firemon: create targets: %w", err)
		}
		return nil
	})
	if err != nil {
		return Collection{}, err
	}
	return c, s.enqueuePending(ctx, c.ID)
}

func ensureCollectionAvailable(tx *gorm.DB, kind CollectionKind, ids []int64) error {
	if kind != CollectCapture {
		return nil
	}
	var imports int64
	err := tx.Model(&Import{}).Where("instance_id IN ? AND status IN ?", ids, []JobStatus{JobQueued, JobRunning}).Count(&imports).Error
	if err != nil {
		return err
	}
	if imports > 0 {
		return ErrConflict.WithMessage("设备有尚未完成的配置导入")
	}
	return ensureNoActiveCapture(tx, ids)
}

func ensureNoActiveCapture(tx *gorm.DB, ids []int64) error {
	var busy int64
	err := tx.Model(&CollectionTarget{}).Joins("JOIN firemon_collections c ON c.id=firemon_collection_targets.collection_id").
		Where("c.kind=? AND firemon_collection_targets.instance_id IN ? AND firemon_collection_targets.status IN ?", CollectCapture, ids, []TargetStatus{TargetPending, TargetRunning}).Count(&busy).Error
	if err != nil {
		return err
	}
	if busy > 0 {
		return ErrConflict.WithMessage("设备已有未完成的配置采集任务")
	}
	return nil
}

// enqueuePending repairs partial queue publication using the original per-target task IDs.
func (s *Service) enqueuePending(ctx context.Context, id int64) error {
	var pending []int64
	if err := s.db.WithContext(ctx).Model(&CollectionTarget{}).Where("collection_id = ? AND status = ?", id, TargetPending).Order("id").Pluck("id", &pending).Error; err != nil {
		return fmt.Errorf("firemon: pending collection targets: %w", err)
	}
	for _, id := range pending {
		if err := s.enqueue(ctx, collectTask(id)); err != nil {
			return err
		}
	}
	return nil
}

// Collections returns one page of collections, newest first.
func (s *Service) Collections(ctx context.Context, actor int64, f CollectionFilter) (page.Result[Collection], error) {
	q := s.db.WithContext(ctx).Model(&Collection{})
	if f.Mine {
		q = q.Where("created_by = ?", actor)
	}
	res, err := database.Paginate[Collection](q.Order("id DESC"), f.Query)
	if err != nil {
		return page.Result[Collection]{}, fmt.Errorf("firemon: list collections: %w", err)
	}
	return res, nil
}

// Collection returns a collection with its targets.
func (s *Service) Collection(ctx context.Context, id int64) (CollectionDetail, error) {
	var out CollectionDetail
	if err := s.db.WithContext(ctx).Take(&out.Collection, id).Error; err != nil {
		return CollectionDetail{}, notFound(err, ErrCollectionNotFound, "load collection")
	}
	if err := s.db.WithContext(ctx).Where("collection_id = ?", id).Order("id").Find(&out.Targets).Error; err != nil {
		return CollectionDetail{}, fmt.Errorf("firemon: collection targets %d: %w", id, err)
	}
	return out, nil
}

// CancelCollection cancels pending targets and interrupts running ones.
// Evidence already captured is kept.
func (s *Service) CancelCollection(ctx context.Context, id int64) error {
	var running []int64
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		res := tx.Model(&Collection{}).Where("id = ? AND status IN ?", id, []CollectionStatus{CollectionQueued, CollectionRunning}).
			Updates(map[string]any{"cancel_requested": true, "updated_at": s.now()})
		if res.Error != nil {
			return fmt.Errorf("firemon: cancel collection %d: %w", id, res.Error)
		}
		if res.RowsAffected == 0 {
			if _, err := s.Collection(ctx, id); err != nil {
				return err
			}
			return ErrNotCancellable
		}
		if err := tx.Model(&CollectionTarget{}).Where("collection_id = ? AND status = ?", id, TargetPending).
			Updates(map[string]any{"status": TargetCancelled, "error_code": "cancelled", "finished_at": s.now()}).Error; err != nil {
			return fmt.Errorf("firemon: cancel targets %d: %w", id, err)
		}
		if err := tx.Model(&CollectionTarget{}).Where("collection_id = ? AND status = ?", id, TargetRunning).
			Pluck("id", &running).Error; err != nil {
			return fmt.Errorf("firemon: running targets %d: %w", id, err)
		}
		return settle(tx, id, s.now())
	})
	if err != nil {
		return err
	}
	for _, t := range running {
		s.cancelTask(collectTask(t).taskID)
	}
	return nil
}

func (r *Runner) collectTask(ctx context.Context, t *asynq.Task) error {
	id, err := decode(t)
	if err != nil {
		return err
	}
	tg, ok, err := r.claimTarget(ctx, id)
	if err != nil || !ok {
		return err
	}
	status, code, snapshotID := r.collect(ctx, tg)
	if retryable(code) && ctx.Err() == nil {
		retried, _ := asynq.GetRetryCount(ctx)
		maxRetry, _ := asynq.GetMaxRetry(ctx)
		if retried < maxRetry {
			if err := r.svc.db.WithContext(ctx).Model(&CollectionTarget{}).Where("id = ? AND status = ?", id, TargetRunning).
				Updates(map[string]any{"status": TargetPending, "error_code": code, "started_at": nil}).Error; err != nil {
				return fmt.Errorf("firemon: requeue target %d: %w", id, err)
			}
			return fmt.Errorf("firemon: collect target %d: %s", id, code) // asynq retries with backoff
		}
	}
	return r.finishTarget(ctx, tg, status, code, snapshotID)
}

// claimTarget moves a pending target of a live collection to running.
func (r *Runner) claimTarget(ctx context.Context, id int64) (CollectionTarget, bool, error) {
	var tg CollectionTarget
	claimed := false
	err := r.svc.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		res := tx.Model(&CollectionTarget{}).
			Where("id = ? AND status = ? AND collection_id IN (SELECT id FROM firemon_collections WHERE NOT cancel_requested)", id, TargetPending).
			Updates(map[string]any{"status": TargetRunning, "started_at": r.svc.now()})
		if res.Error != nil {
			return fmt.Errorf("firemon: claim target %d: %w", id, res.Error)
		}
		if res.RowsAffected == 0 {
			return nil
		}
		claimed = true
		if err := tx.Take(&tg, id).Error; err != nil {
			return fmt.Errorf("firemon: load target %d: %w", id, err)
		}
		return tx.Model(&Collection{}).Where("id = ? AND status = ?", tg.CollectionID, CollectionQueued).
			Updates(map[string]any{"status": CollectionRunning, "updated_at": r.svc.now()}).Error
	})
	return tg, claimed, err
}

// collect runs one read-only session and returns the target's outcome.
// Every failure is an outcome to record, never an error.
func (r *Runner) collect(ctx context.Context, tg CollectionTarget) (TargetStatus, string, *int64) {
	inst, err := r.svc.instance(ctx, r.svc.db, tg.InstanceID)
	if err != nil {
		return TargetFailed, "instance_not_found", nil
	}
	var c Collection
	if err := r.svc.db.WithContext(ctx).Select("kind").Take(&c, tg.CollectionID).Error; err != nil {
		return TargetFailed, "internal", nil
	}
	if inst.ArchivedAt != nil {
		return TargetFailed, "instance_archived", nil
	}
	if inst.DeviceID == nil {
		return TargetFailed, "device_not_ready", nil
	}
	kind := c.Kind
	target, err := r.resolver.Resolve(ctx, *inst.DeviceID, access.ModeRead)
	if err != nil {
		return TargetFailed, "device_not_ready", nil
	}
	if kind == CollectCapture && profileVendors[target.Profile] != inst.Vendor {
		return TargetFailed, "profile_unsupported", nil
	}
	holder := "firemon.collection:" + strconv.FormatInt(tg.ID, 10)
	if err := r.leases.Acquire(ctx, *inst.DeviceID, holder, r.svc.cfg.CollectTimeout+time.Minute); err != nil {
		if errors.Is(err, access.ErrQuarantined) {
			return TargetFailed, "device_quarantined", nil
		}
		return TargetFailed, "device_busy", nil
	}
	text, role, code := r.read(ctx, target, kind, inst.Vendor)
	observed := r.svc.now()
	if role != nil {
		r.observeRole(context.WithoutCancel(ctx), inst, *role, observed)
	}
	// Nothing was written, so the outcome is always known.
	if err := r.leases.Release(ctx, *inst.DeviceID, holder, access.OutcomeKnown, ""); err != nil {
		r.log.WarnContext(ctx, "firemon collection lease release failed", slog.Int64("target_id", tg.ID), slog.Any("error", err))
	}
	if code != "" {
		return TargetFailed, code, nil
	}
	if kind == CollectLoginTest {
		return TargetSucceeded, "", nil
	}
	id, err := r.publish(ctx, publication{inst: inst, text: text, complete: true, origin: OriginCapture, capturedAt: &observed})
	if err != nil {
		code := errorCode(err)
		if code == "internal" {
			r.log.ErrorContext(ctx, "firemon capture not published", slog.Int64("target_id", tg.ID), slog.Any("error", err))
		}
		return TargetFailed, code, nil
	}
	return TargetSucceeded, "", &id
}

// read opens the session, reads the device's HA role and, for a capture,
// the running configuration. It returns a failure code or "".
func (r *Runner) read(ctx context.Context, target access.Target, kind CollectionKind, vendor string) (text string, role *string, code string) {
	sess, err := r.dial(ctx, target)
	if err != nil {
		if ctx.Err() != nil {
			return "", nil, "cancelled"
		}
		return "", nil, "connection_failed"
	}
	observedRole := haRole(ctx, sess, vendor)
	role = &observedRole
	if kind == CollectCapture {
		cfg, err := sess.Config(ctx)
		switch {
		case ctx.Err() != nil:
			code = "cancelled"
		case err != nil:
			code = "capture_failed"
		case len(cfg) > r.svc.cfg.MaxConfigBytes:
			code = ErrConfigTooLarge.Reason
		default:
			text = cfg
		}
	}
	if err := sess.Close(); err != nil && code == "" && kind == CollectLoginTest {
		code = "close_failed"
	}
	return text, role, code
}

// haRole reads the HA role a device reports: from its prompt, or else from
// the vendor's read-only HA state command. It is "" when the device does
// not say.
type roleSession interface {
	Prompt() string
	ReadResponse(ctx context.Context, command string) (terminal.Response, error)
}

func haRole(ctx context.Context, sess roleSession, vendor string) string {
	v, err := vendorOf(vendor)
	if err != nil {
		return ""
	}
	p, err := platformOf(v, parse.Limits{})
	if err != nil {
		return ""
	}
	role := p.HARole(sess.Prompt(), "")
	if role == fm.HARoleUnknown && p.HAStateCommand != "" {
		if reply, err := sess.ReadResponse(ctx, p.HAStateCommand); err == nil {
			role = p.HARole(sess.Prompt(), reply.Text())
		}
	}
	return string(role)
}

// finishTarget records a target's outcome and settles its collection.
func (r *Runner) finishTarget(ctx context.Context, tg CollectionTarget, status TargetStatus, code string, snapshotID *int64) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if code == "cancelled" {
		status = TargetCancelled
	}
	now := r.svc.now()
	return r.svc.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		err := tx.Model(&CollectionTarget{}).Where("id = ? AND status = ?", tg.ID, TargetRunning).Updates(map[string]any{
			"status": status, "error_code": code, "snapshot_id": snapshotID, "finished_at": now,
		}).Error
		if err != nil {
			return fmt.Errorf("firemon: finish target %d: %w", tg.ID, err)
		}
		return settle(tx, tg.CollectionID, now)
	})
}

// settle recomputes a collection's counts and, once no target is pending
// or running, its final status.
func settle(tx *gorm.DB, id int64, now time.Time) error {
	var rows []struct {
		Status TargetStatus
		N      int
	}
	if err := tx.Model(&CollectionTarget{}).Select("status, count(*) AS n").Where("collection_id = ?", id).
		Group("status").Scan(&rows).Error; err != nil {
		return fmt.Errorf("firemon: count targets %d: %w", id, err)
	}
	c := map[TargetStatus]int{}
	total := 0
	for _, r := range rows {
		c[r.Status] = r.N
		total += r.N
	}
	update := map[string]any{
		"succeeded_count": c[TargetSucceeded], "failed_count": c[TargetFailed],
		"cancelled_count": c[TargetCancelled], "updated_at": now,
	}
	if c[TargetPending]+c[TargetRunning] == 0 && total > 0 {
		update["status"] = finalCollection(c, total)
		update["finished_at"] = now
	}
	if err := tx.Model(&Collection{}).Where("id = ?", id).Updates(update).Error; err != nil {
		return fmt.Errorf("firemon: settle collection %d: %w", id, err)
	}
	return nil
}

func finalCollection(c map[TargetStatus]int, total int) CollectionStatus {
	switch {
	case c[TargetSucceeded] == total:
		return CollectionSucceeded
	case c[TargetCancelled] == total:
		return CollectionCancelled
	case c[TargetSucceeded] > 0:
		return CollectionPartiallyFailed
	case c[TargetFailed] == 0:
		return CollectionCancelled
	}
	return CollectionFailed
}

// retryable reports whether a failure may pass on a later attempt.
func retryable(code string) bool {
	return code == "device_busy" || code == "connection_failed"
}

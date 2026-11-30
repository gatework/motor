package fabric

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/hibiken/asynq"
	"golang.org/x/sync/errgroup"
	"gorm.io/gorm"

	fabricdevice "github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/parse"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/page"
	"github.com/gatework/motor/internal/platform/task"
)

// CollectionInput requests a collection. Repeating a request key returns
// the collection it created.
type CollectionInput struct {
	RequestKey string `json:"requestKey" binding:"required,uuid"`
	Mode       Mode   `json:"mode" binding:"required,oneof=all runtime configuration"`
}

// CollectionDetail is a collection with its devices.
type CollectionDetail struct {
	Collection

	Targets []CollectionTarget `json:"targets"`
}

// RequestCollection queues a collection of every member of a fabric.
func (s *Service) RequestCollection(ctx context.Context, actor, fabricID int64, in CollectionInput) (Collection, error) {
	var prior Collection
	err := s.db.WithContext(ctx).Take(&prior, "created_by = ? AND request_key = ?", actor, in.RequestKey).Error
	switch {
	case err == nil && prior.FabricID == fabricID && prior.Mode == in.Mode:
		return prior, nil
	case err == nil:
		return Collection{}, ErrKeyReused
	case !errors.Is(err, gorm.ErrRecordNotFound):
		return Collection{}, fmt.Errorf("fabric: find collection request: %w", err)
	}
	return s.queueCollection(ctx, fabricID, in.Mode, TriggerManual, &actor, &in.RequestKey)
}

// Collections returns one page of a fabric's collections, newest first.
func (s *Service) Collections(ctx context.Context, fabricID int64, q page.Query) (page.Result[Collection], error) {
	if _, err := s.load(ctx, fabricID); err != nil {
		return page.Result[Collection]{}, err
	}
	res, err := database.Paginate[Collection](s.db.WithContext(ctx).Model(&Collection{}).
		Where("fabric_id = ?", fabricID).Order("id DESC"), q)
	if err != nil {
		return page.Result[Collection]{}, fmt.Errorf("fabric: collections: %w", err)
	}
	return res, nil
}

// Collection returns one collection with its devices.
func (s *Service) Collection(ctx context.Context, id int64) (CollectionDetail, error) {
	var out CollectionDetail
	db := s.db.WithContext(ctx)
	err := db.Take(&out.Collection, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return CollectionDetail{}, ErrCollectionNotFound
	}
	if err != nil {
		return CollectionDetail{}, fmt.Errorf("fabric: collection %d: %w", id, err)
	}
	if err := db.Where("collection_id = ?", id).Order("device_name, id").Find(&out.Targets).Error; err != nil {
		return CollectionDetail{}, fmt.Errorf("fabric: collection targets %d: %w", id, err)
	}
	if out.Targets == nil {
		out.Targets = []CollectionTarget{}
	}
	return out, nil
}

// queueCollection records a collection of the fabric's current members
// and enqueues it. At most one collection per fabric is active.
func (s *Service) queueCollection(ctx context.Context, fabricID int64, mode Mode, trigger Trigger, actor *int64, key *string) (Collection, error) {
	if _, err := s.load(ctx, fabricID); err != nil {
		return Collection{}, err
	}
	members, err := s.members(ctx, fabricID)
	if err != nil {
		return Collection{}, err
	}
	if len(members) == 0 {
		return Collection{}, ErrNoMembers
	}
	c := Collection{
		FabricID: fabricID, Mode: mode, Trigger: trigger, Status: CollectionQueued, RequestKey: key,
		CreatedBy: actor, TargetCount: len(members), CreatedAt: s.now(),
	}
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&c).Error; err != nil {
			if database.IsDuplicate(err) {
				return ErrCollectionRunning
			}
			return fmt.Errorf("fabric: create collection: %w", err)
		}
		rows := make([]CollectionTarget, 0, len(members))
		for _, d := range members {
			rows = append(rows, CollectionTarget{CollectionID: c.ID, DeviceID: d.ID, DeviceIP: d.IP, DeviceName: d.Name, Status: TargetPending})
		}
		if err := tx.Create(&rows).Error; err != nil {
			return fmt.Errorf("fabric: create collection targets: %w", err)
		}
		return nil
	})
	if err != nil {
		return Collection{}, err
	}
	return c, s.enqueueCollection(ctx, c)
}

func (s *Service) enqueueCollection(ctx context.Context, c Collection) error {
	b, err := json.Marshal(idPayload{ID: c.ID})
	if err != nil {
		return fmt.Errorf("fabric: encode collection: %w", err)
	}
	_, err = s.tasks.EnqueueContext(ctx, asynq.NewTask(TypeCollect, b),
		asynq.Queue(task.QueueDefault), asynq.MaxRetry(2), asynq.TaskID(collectionTaskID(c.ID)),
		asynq.Timeout(s.collectionBudget(c.TargetCount)))
	if err != nil && !errors.Is(err, asynq.ErrTaskIDConflict) {
		return fmt.Errorf("fabric: enqueue collection %d: %w", c.ID, err)
	}
	return nil
}

// collectionBudget is how long a collection of n devices may run; the
// fabric lock lasts as long.
func (s *Service) collectionBudget(n int) time.Duration {
	rounds := (n + s.cfg.CollectParallel - 1) / s.cfg.CollectParallel
	return time.Duration(max(rounds, 1))*(s.cfg.DeviceTimeout+time.Minute) + 5*time.Minute
}

// collect runs one collection: fabric lock, claim, every device under its
// own read lease, then an assessment.
func (r *Runner) collect(ctx context.Context, t *asynq.Task) error {
	var p idPayload
	if err := json.Unmarshal(t.Payload(), &p); err != nil {
		return fmt.Errorf("fabric: decode collection: %w: %w", err, asynq.SkipRetry)
	}
	var c Collection
	err := r.svc.db.WithContext(ctx).Take(&c, p.ID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) || (err == nil && c.Status != CollectionQueued) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("fabric: load collection %d: %w", p.ID, err)
	}
	holder := "fabric.collection:" + strconv.FormatInt(c.ID, 10)
	if err := r.leases.LockFabric(ctx, c.FabricID, holder, r.svc.collectionBudget(c.TargetCount)); err != nil {
		if errors.Is(err, access.ErrFabricBusy) {
			return nil // a change or another collection holds the fabric; recovery re-enqueues
		}
		return fmt.Errorf("fabric: lock for collection %d: %w", c.ID, err)
	}
	defer r.unlock(ctx, c.FabricID, holder)
	res := r.svc.db.WithContext(ctx).Model(&Collection{}).Where("id = ? AND status = ?", c.ID, CollectionQueued).
		Updates(map[string]any{"status": CollectionRunning, "started_at": r.svc.now()})
	if res.Error != nil {
		return fmt.Errorf("fabric: claim collection %d: %w", c.ID, res.Error)
	}
	if res.RowsAffected == 0 {
		return nil
	}
	var targets []CollectionTarget
	if err := r.svc.db.WithContext(ctx).Where("collection_id = ? AND status = ?", c.ID, TargetPending).
		Find(&targets).Error; err != nil {
		r.settleCollection(ctx, c.ID, "internal_error")
		return fmt.Errorf("fabric: collection targets %d: %w", c.ID, err)
	}
	var g errgroup.Group
	g.SetLimit(r.svc.cfg.CollectParallel)
	for _, tg := range targets {
		g.Go(func() error {
			r.collectTarget(ctx, c, tg, holder)
			return nil
		})
	}
	_ = g.Wait() // collectTarget records failures as outcomes and never returns one
	r.settleCollection(ctx, c.ID, "")
	if err := r.svc.assessFabric(context.WithoutCancel(ctx), c.FabricID, &c.ID); err != nil {
		r.log.ErrorContext(ctx, "fabric assessment failed", slog.Int64("fabric_id", c.FabricID), slog.Any("error", err))
	}
	return nil
}

// collectTarget collects one device and records its outcome.
func (r *Runner) collectTarget(ctx context.Context, c Collection, tg CollectionTarget, holder string) {
	db := r.svc.db.WithContext(ctx)
	res := db.Model(&CollectionTarget{}).Where("id = ? AND status = ?", tg.ID, TargetPending).
		Updates(map[string]any{"status": TargetRunning, "started_at": r.svc.now()})
	if res.Error != nil || res.RowsAffected == 0 {
		return
	}
	status, code := r.readDevice(ctx, c, tg, holder)
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := r.svc.db.WithContext(fctx).Model(&CollectionTarget{}).Where("id = ?", tg.ID).
		Updates(map[string]any{"status": status, "error_code": code, "finished_at": r.svc.now()}).Error; err != nil {
		r.log.ErrorContext(ctx, "fabric collection target not recorded", slog.Int64("target_id", tg.ID), slog.Any("error", err))
	}
}

// readDevice takes the device's read lease, collects and stores the
// evidence. Every failure is an outcome.
func (r *Runner) readDevice(ctx context.Context, c Collection, tg CollectionTarget, holder string) (TargetStatus, string) {
	resolved, err := r.svc.resolver.Resolve(ctx, tg.DeviceID, access.ModeRead)
	if err != nil {
		return TargetFailed, "device_not_ready"
	}
	if resolved.Profile != platformNXOS {
		return TargetFailed, "unsupported_platform"
	}
	if err := r.leases.Acquire(ctx, tg.DeviceID, holder, r.svc.cfg.DeviceTimeout+time.Minute); err != nil {
		if errors.Is(err, access.ErrQuarantined) {
			return TargetFailed, "device_quarantined"
		}
		return TargetFailed, "device_busy"
	}
	dctx, cancel := context.WithTimeout(ctx, r.svc.cfg.DeviceTimeout)
	dims := dimensions(c.Mode)
	sw, snap := r.collectSwitch(dctx, resolved, dims)
	cancel()
	if relErr := r.leases.Release(ctx, tg.DeviceID, holder, access.OutcomeKnown, ""); relErr != nil {
		r.log.WarnContext(ctx, "fabric read lease release failed", slog.Int64("device_id", tg.DeviceID), slog.Any("error", relErr))
	}
	if err := r.svc.storeSnapshot(context.WithoutCancel(ctx), c.ID, tg.DeviceID, snap); err != nil {
		r.log.ErrorContext(ctx, "fabric evidence not stored", slog.Int64("device_id", tg.DeviceID), slog.Any("error", err))
		return TargetFailed, "evidence_not_stored"
	}
	if usages := capacityUsages(sw); len(usages) > 0 {
		if err := r.svc.db.WithContext(context.WithoutCancel(ctx)).Model(&CollectionTarget{}).Where("id = ?", tg.ID).Select("capacity").Updates(CollectionTarget{Capacity: usages}).Error; err != nil {
			return TargetFailed, "evidence_not_stored"
		}
	}
	return snapshotOutcome(snap, dims)
}

// settleCollection counts targets and finishes the collection.
func (r *Runner) settleCollection(ctx context.Context, id int64, code string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := r.svc.settleCollection(ctx, id, code); err != nil {
		r.log.ErrorContext(ctx, "fabric collection outcome not recorded", slog.Int64("collection_id", id), slog.Any("error", err))
	}
}

// settleCollection fails unfinished targets with code (when set) and
// records the collection's counts and final status.
func (s *Service) settleCollection(ctx context.Context, id int64, code string) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		now := s.now()
		if code != "" {
			if err := tx.Model(&CollectionTarget{}).Where("collection_id = ? AND status IN ?", id, []TargetStatus{TargetPending, TargetRunning}).
				Updates(map[string]any{"status": TargetFailed, "error_code": code, "finished_at": now}).Error; err != nil {
				return fmt.Errorf("fabric: fail collection targets %d: %w", id, err)
			}
		}
		var rows []struct {
			Status TargetStatus
			N      int
		}
		if err := tx.Model(&CollectionTarget{}).Select("status, count(*) AS n").Where("collection_id = ?", id).
			Group("status").Scan(&rows).Error; err != nil {
			return fmt.Errorf("fabric: count collection targets %d: %w", id, err)
		}
		n := map[TargetStatus]int{}
		for _, r := range rows {
			n[r.Status] = r.N
		}
		status := CollectionPartial
		switch {
		case n[TargetComplete] > 0 && n[TargetPartial]+n[TargetFailed]+n[TargetPending]+n[TargetRunning] == 0:
			status = CollectionSucceeded
		case n[TargetComplete]+n[TargetPartial] == 0:
			status = CollectionFailed
		}
		return tx.Model(&Collection{}).Where("id = ?", id).Updates(map[string]any{
			"status": status, "complete_count": n[TargetComplete], "partial_count": n[TargetPartial],
			"failed_count": n[TargetFailed], "error_code": code, "finished_at": now,
		}).Error
	})
}

// collectSwitch gathers a leased device's requested evidence in probe order.
func (r *Runner) collectSwitch(ctx context.Context, target access.Target, dims []evidence.Dimension) (*fabricdevice.Switch, observationsByDimension) {
	sw := &fabricdevice.Switch{Identity: switchIdentity(target.Device, "")}
	out := make(observationsByDimension, len(dims))
	dialErr := r.dial(ctx, target, func(ctx context.Context, c Conversation) error {
		for _, dim := range dims {
			out[dim] = readDimension(ctx, c, sw, dim)
		}
		return nil
	})
	for _, dim := range dims {
		if _, ok := out[dim]; !ok {
			out[dim] = failedDimension(dialErr)
		}
	}
	return sw, out
}

func readDimension(ctx context.Context, c Conversation, sw *fabricdevice.Switch, dim evidence.Dimension) collectedDimension {
	if sw.Configured() && nxos.Absent(sw.Config, dim) {
		sw.Coverage = sw.Coverage.With(dim, evidence.StatusComplete)
		return collectedDimension{status: evidence.StatusComplete, at: time.Now(), facts: dimensionFacts(sw, dim)}
	}
	command, err := (nxos.Profile{}).Command(dim)
	if err != nil {
		return failedDimension(err)
	}
	raw, err := c.Read(ctx, command)
	if err != nil {
		return failedDimension(err)
	}
	if err := ctx.Err(); err != nil {
		return failedDimension(err)
	}
	if len(raw) > parse.DefaultMaxBytes {
		return failedDimension(failure.New(failure.CodeLimit, "read device output"))
	}
	nxos.Observe(ctx, sw, dim, nxos.Text(ctx, capture.Output{Command: command, Raw: raw}))
	if err := ctx.Err(); err != nil {
		return failedDimension(err)
	}
	status := sw.Coverage.Status(dim)
	if dim == fabricdevice.DimConfig && (sw.Config == nil || sw.Config.Hostname == "") && status.Complete() {
		sw.Coverage = sw.Coverage.With(dim, evidence.StatusFailed)
		return collectedDimension{status: evidence.StatusFailed, at: time.Now(), issues: []evidence.Issue{{Code: nxos.IssueConfigMalformed}}}
	}
	return collectedDimension{status: status, at: time.Now(), facts: dimensionFacts(sw, dim), issues: sw.Issues[dim]}
}

func failedDimension(err error) collectedDimension {
	code := failure.Primary(err)
	return collectedDimension{status: evidence.StatusFailed, at: time.Now(), issues: []evidence.Issue{{Code: code.String()}}}
}

// snapshotOutcome classifies a device's snapshot over the requested
// dimensions and returns the first issue as the code.
func snapshotOutcome(snap observationsByDimension, dims []evidence.Dimension) (TargetStatus, string) {
	complete, usable := 0, 0
	code := ""
	for _, dim := range dims {
		o := snap[dim]
		if o.status.Complete() {
			complete++
		}
		if o.status.Usable() {
			usable++
		}
		if code == "" && len(o.issues) > 0 && !o.status.Complete() {
			code = o.issues[0].Code
		}
	}
	switch {
	case complete == len(dims):
		return TargetComplete, ""
	case usable == 0:
		if code == "" {
			code = "collection_failed"
		}
		return TargetFailed, code
	default:
		return TargetPartial, code
	}
}

func collectionTaskID(id int64) string { return "fabric-collect-" + strconv.FormatInt(id, 10) }

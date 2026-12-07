package firemon

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/httpx"
)

const typeCollectionSchedule = "firemon:collection-schedule"

// ScheduleInput describes the operator’s reviewed cadence and configuration version.
type ScheduleInput struct {
	Version       int64  `json:"version" binding:"gte=0"`
	Enabled       bool   `json:"enabled"`
	Frequency     string `json:"frequency" binding:"required,oneof=hourly daily"`
	TimeOfDay     string `json:"time" binding:"required"`
	IntervalHours int    `json:"intervalHours" binding:"min=1,max=24"`
}

// CollectionSchedule controls recurring read-only captures of a logical firewall.
type CollectionSchedule struct {
	ScheduleInput
	InstanceID int64      `json:"instanceId" gorm:"primaryKey;autoIncrement:false"`
	UpdatedBy  int64      `json:"-"`
	NextRunAt  *time.Time `json:"nextRunAt,omitempty"`
	LastRunAt  *time.Time `json:"lastRunAt,omitempty"`
}

// TableName implements the GORM table mapping.
func (CollectionSchedule) TableName() string { return "firemon_collection_schedules" }

func (in ScheduleInput) next(now time.Time) (time.Time, error) {
	hm, err := time.Parse("15:04", in.TimeOfDay)
	if err != nil || hm.Format("15:04") != in.TimeOfDay || in.IntervalHours < 1 || in.IntervalHours > 24 {
		return time.Time{}, apperr.ErrInvalid.WithMessage("请填写有效的采集时间和 1–24 小时的间隔")
	}
	if in.Frequency == "hourly" {
		return now.Add(time.Duration(in.IntervalHours) * time.Hour), nil
	}
	if in.Frequency != "daily" {
		return time.Time{}, apperr.ErrInvalid.WithMessage("请选择每日或每小时采集")
	}
	loc := time.FixedZone("Asia/Shanghai", 8*3600)
	y, m, d := now.In(loc).Date()
	next := time.Date(y, m, d, hm.Hour(), hm.Minute(), 0, 0, loc)
	if !next.After(now) {
		next = next.AddDate(0, 0, 1)
	}
	return next, nil
}

func (h *Handler) registerCollectionSchedules(r gin.IRoutes, z *authz.Guard) {
	r.GET("/firemon/collection-schedules", z.Require(PermList), func(c *gin.Context) {
		var rows []CollectionSchedule
		err := h.svc.db.WithContext(c.Request.Context()).Order("instance_id").Find(&rows).Error
		httpx.Respond(c, rows, err)
	})
	r.PUT("/firemon/instances/:id/collection-schedule", z.Require(PermList), z.Require(PermQuery), z.Require(PermConfig), z.Require(PermCollect), func(c *gin.Context) {
		withBody(c, func(ctx context.Context, id int64, in ScheduleInput) (CollectionSchedule, error) {
			return h.svc.SetCollectionSchedule(ctx, auth.Actor(c), id, in)
		})
	})
}

// SetCollectionSchedule replaces the reviewed version. Version zero creates a plan.
func (s *Service) SetCollectionSchedule(ctx context.Context, actor, id int64, in ScheduleInput) (CollectionSchedule, error) {
	next, err := in.next(s.now())
	if err != nil {
		return CollectionSchedule{}, err
	}
	doc := CollectionSchedule{ScheduleInput: in, InstanceID: id, UpdatedBy: actor}
	if in.Enabled {
		doc.NextRunAt = &next
	}
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		inst, err := s.instance(ctx, tx, id)
		if err != nil {
			return err
		}
		if in.Enabled && (inst.ArchivedAt != nil || inst.DeviceID == nil) {
			return ErrOfflineInstance
		}
		members, err := collectionMembers(tx, inst)
		if err != nil {
			return err
		}
		doc.InstanceID = members[0]
		doc.Version++
		if in.Version == 0 {
			res := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&doc)
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected == 0 {
				return ErrConflict
			}
			return nil
		}
		res := tx.Model(&doc).Clauses(clause.Returning{}).Where("instance_id=? AND version=?", doc.InstanceID, in.Version).
			Updates(map[string]any{"version": doc.Version, "enabled": in.Enabled, "frequency": in.Frequency, "time_of_day": in.TimeOfDay, "interval_hours": in.IntervalHours, "next_run_at": doc.NextRunAt, "updated_by": actor})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return ErrConflict
		}
		return nil
	})
	return doc, err
}

func (r *Runner) runCollectionSchedules(ctx context.Context, _ *asynq.Task) error {
	var ids []int64
	now := r.svc.now()
	if err := r.svc.db.WithContext(ctx).Model(&CollectionSchedule{}).Where("enabled AND next_run_at <= ?", now).Order("next_run_at").Pluck("instance_id", &ids).Error; err != nil {
		return err
	}
	var failures []error
	for _, id := range ids {
		if err := r.queueDueSchedule(ctx, id, now); err != nil {
			failures = append(failures, fmt.Errorf("firemon: due schedule %d: %w", id, err))
		}
	}
	return errors.Join(failures...)
}

func (r *Runner) queueDueSchedule(ctx context.Context, id int64, now time.Time) error {
	return r.svc.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var plan CollectionSchedule
		err := tx.Clauses(clause.Locking{Strength: "UPDATE", Options: "SKIP LOCKED"}).Where("instance_id=? AND enabled AND next_run_at <= ?", id, now).Take(&plan).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		active, err := r.scheduleOwnerAllowed(ctx, tx, plan.UpdatedBy)
		if err != nil {
			return err
		}
		if !active {
			return disableCollectionSchedule(tx, plan)
		}
		inst, err := r.svc.instance(ctx, tx, id)
		if err != nil {
			return err
		}
		if inst.ArchivedAt != nil || inst.DeviceID == nil {
			return disableCollectionSchedule(tx, plan)
		}
		targets, err := collectionMembers(tx, inst)
		if err != nil {
			return err
		}
		// A previously independent firewall may since have joined another
		// member's policy context and now shares its schedule.
		if targets[0] != plan.InstanceID {
			return disableCollectionSchedule(tx, plan)
		}
		key := uuid.NewSHA1(uuid.NameSpaceOID, []byte(fmt.Sprintf("firemon:%d:%d:%d", id, plan.Version, plan.NextRunAt.UnixMicro()))).String()
		_, err = r.svc.CreateCollection(ctx, plan.UpdatedBy, CollectionInput{RequestKey: key, Kind: CollectCapture, InstanceIDs: targets})
		if err != nil {
			return err
		}
		next, err := plan.next(now)
		if err != nil {
			return err
		}
		return tx.Model(&plan).Updates(map[string]any{"next_run_at": next, "last_run_at": now}).Error
	})
}

func disableCollectionSchedule(tx *gorm.DB, plan CollectionSchedule) error {
	return tx.Model(&plan).Updates(map[string]any{"enabled": false, "next_run_at": nil, "version": plan.Version + 1}).Error
}

func (r *Runner) scheduleOwnerAllowed(ctx context.Context, tx *gorm.DB, owner int64) (bool, error) {
	if r.scheduleAllowed == nil {
		return false, errors.New("firemon: missing collection schedule authorizer")
	}
	var enabled bool
	if err := tx.Raw("SELECT EXISTS (SELECT 1 FROM users WHERE id=? AND status='active' AND deleted_at IS NULL)", owner).Scan(&enabled).Error; err != nil || !enabled {
		return false, err
	}
	for _, key := range []string{PermList, PermQuery, PermConfig, PermCollect} {
		allowed, err := r.scheduleAllowed(ctx, owner, key)
		if err != nil || !allowed {
			return false, err
		}
	}
	return true, nil
}

// SetScheduleAuthorizer checks the plan owner's current permissions before a scheduled capture.
func (r *Runner) SetScheduleAuthorizer(allowed func(context.Context, int64, string) (bool, error)) {
	r.scheduleAllowed = allowed
}

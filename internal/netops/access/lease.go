package access

import (
	"context"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/database"
)

// Errors returned by leases and locks.
var (
	ErrDeviceBusy    = apperr.New(apperr.KindConflict, "access.device_busy", "设备正被其他任务使用")
	ErrQuarantined   = apperr.New(apperr.KindConflict, "access.device_quarantined", "设备处于隔离状态，需人工确认后解除")
	ErrLeaseNotFound = apperr.New(apperr.KindNotFound, "access.lease_not_found", "设备没有租约")
	ErrLeaseLost     = apperr.New(apperr.KindConflict, "access.lease_lost", "设备租约已不属于当前任务")
	ErrFabricBusy    = apperr.New(apperr.KindConflict, "access.fabric_busy", "Fabric 正被其他任务使用")
)

// LeaseState is whether a lease is held by running work or quarantined.
type LeaseState string

// Lease states.
const (
	LeaseHeld        LeaseState = "held"
	LeaseQuarantined LeaseState = "quarantined"
)

// Outcome is what the holder knows about the device when it releases.
type Outcome int

// Outcomes.
const (
	// OutcomeKnown means the device is in a state the holder recorded:
	// nothing was changed, or every change was confirmed.
	OutcomeKnown Outcome = iota
	// OutcomeUncertain means a change may or may not have been applied.
	// The device is quarantined until an operator checks it.
	OutcomeUncertain
)

// Lease is exclusive permission for one piece of work to open sessions to
// one device.
type Lease struct {
	DeviceID     int64      `json:"deviceId" gorm:"primaryKey"`
	OccurrenceID string     `json:"occurrenceId" gorm:"type:uuid;default:gen_random_uuid()"`
	Holder       string     `json:"holder"`
	State        LeaseState `json:"state"`
	Reason       string     `json:"reason"`
	AcquiredAt   time.Time  `json:"acquiredAt"`
	ExpiresAt    time.Time  `json:"expiresAt"`
}

// TableName implements gorm's tabler.
func (Lease) TableName() string { return "device_leases" }

// FabricLock is exclusive permission to coordinate work on one fabric.
type FabricLock struct {
	FabricID   int64 `gorm:"primaryKey"`
	Holder     string
	AcquiredAt time.Time
	ExpiresAt  time.Time
}

// TableName implements gorm's tabler.
func (FabricLock) TableName() string { return "fabric_locks" }

// Leases grants and releases device leases and fabric locks.
type Leases struct {
	db  *gorm.DB
	now func() time.Time
}

// NewLeases returns the lease service.
func NewLeases(db *gorm.DB) *Leases {
	return &Leases{db: db, now: time.Now}
}

// Acquire takes the device for holder until ttl passes. Holders are
// strings such as "deploy.target:42"; the same holder may not take a lease
// twice. An expired lease still blocks: only the sweep decides that its
// outcome is unknown.
func (s *Leases) Acquire(ctx context.Context, deviceID int64, holder string, ttl time.Duration) error {
	now := s.now()
	l := Lease{DeviceID: deviceID, Holder: holder, State: LeaseHeld, AcquiredAt: now, ExpiresAt: now.Add(ttl)}
	res := s.db.WithContext(ctx).Clauses(clause.OnConflict{DoNothing: true}).Create(&l)
	if res.Error != nil {
		return fmt.Errorf("access: acquire lease %d: %w", deviceID, res.Error)
	}
	if res.RowsAffected == 1 {
		return nil
	}
	var cur Lease
	err := s.db.WithContext(ctx).Take(&cur, "device_id = ?", deviceID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ErrDeviceBusy // released between the insert and the read; the caller may retry
	}
	if err != nil {
		return fmt.Errorf("access: read lease %d: %w", deviceID, err)
	}
	if cur.State == LeaseQuarantined {
		return ErrQuarantined
	}
	return ErrDeviceBusy
}

// Release ends holder's lease. An uncertain outcome quarantines the device
// instead. Releasing a lease the holder no longer has reports ErrLeaseLost:
// the sweep or an operator took it, and the caller must not assume its work
// was the last to touch the device.
func (s *Leases) Release(ctx context.Context, deviceID int64, holder string, outcome Outcome, reason string) error {
	// Release must be recorded even when the work's context has ended.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return releaseLease(s.db.WithContext(ctx), deviceID, holder, outcome, reason)
}

// ReleaseWithResult records a device operation's terminal result and resolves
// its lease in the same transaction. A failed record leaves the lease held.
func (s *Leases) ReleaseWithResult(ctx context.Context, deviceID int64, holder string, outcome Outcome, reason string, record func(*gorm.DB) error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := record(tx); err != nil {
			return err
		}
		return releaseLease(tx.Where("expires_at > ?", s.now()), deviceID, holder, outcome, reason)
	})
}

func releaseLease(db *gorm.DB, deviceID int64, holder string, outcome Outcome, reason string) error {
	q := db.Where("device_id = ? AND holder = ? AND state = ?", deviceID, holder, LeaseHeld)
	var res *gorm.DB
	if outcome == OutcomeUncertain {
		res = q.Model(&Lease{}).Updates(map[string]any{"state": LeaseQuarantined, "reason": reason})
	} else {
		res = q.Delete(&Lease{})
	}
	return database.Affected(res, ErrLeaseLost)
}

// Sweep quarantines every expired lease, whose holder vanished without
// reporting an outcome, and drops every expired fabric lock. It returns how
// many leases it quarantined.
func (s *Leases) Sweep(ctx context.Context) (int64, error) {
	now := s.now()
	res := s.db.WithContext(ctx).Model(&Lease{}).Where("state = ? AND expires_at < ?", LeaseHeld, now).
		Updates(map[string]any{"state": LeaseQuarantined, "reason": "expired"})
	if res.Error != nil {
		return 0, fmt.Errorf("access: sweep leases: %w", res.Error)
	}
	if err := s.db.WithContext(ctx).Where("expires_at < ?", now).Delete(&FabricLock{}).Error; err != nil {
		return res.RowsAffected, fmt.Errorf("access: sweep fabric locks: %w", err)
	}
	return res.RowsAffected, nil
}

// List returns every lease, quarantined first.
func (s *Leases) List(ctx context.Context) ([]Lease, error) {
	var out []Lease
	if err := s.db.WithContext(ctx).Order("state DESC, acquired_at").Find(&out).Error; err != nil {
		return nil, fmt.Errorf("access: list leases: %w", err)
	}
	if out == nil {
		out = []Lease{}
	}
	return out, nil
}

// LockFabric takes the fabric for holder until ttl passes. An expired lock
// is replaced.
func (s *Leases) LockFabric(ctx context.Context, fabricID int64, holder string, ttl time.Duration) error {
	now := s.now()
	l := FabricLock{FabricID: fabricID, Holder: holder, AcquiredAt: now, ExpiresAt: now.Add(ttl)}
	res := s.db.WithContext(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "fabric_id"}},
		DoUpdates: clause.AssignmentColumns([]string{"holder", "acquired_at", "expires_at"}),
		Where:     clause.Where{Exprs: []clause.Expression{clause.Lt{Column: "fabric_locks.expires_at", Value: now}}},
	}).Create(&l)
	if res.Error != nil {
		return fmt.Errorf("access: lock fabric %d: %w", fabricID, res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrFabricBusy
	}
	return nil
}

// UnlockFabric releases holder's fabric lock. A lock that already expired
// and was taken by someone else is left alone.
func (s *Leases) UnlockFabric(ctx context.Context, fabricID int64, holder string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := s.db.WithContext(ctx).Where("fabric_id = ? AND holder = ?", fabricID, holder).Delete(&FabricLock{}).Error; err != nil {
		return fmt.Errorf("access: unlock fabric %d: %w", fabricID, err)
	}
	return nil
}

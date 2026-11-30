package access

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/page"
)

// ErrQuarantineChanged asks the operator to inspect the current lease before releasing it.
var ErrQuarantineChanged = apperr.New(apperr.KindConflict, "access.quarantine_changed", "隔离记录已变化，请刷新后核对")

// ReleaseInput binds an operator's verification to the original lease.
type ReleaseInput struct {
	OccurrenceID string `json:"occurrenceId" binding:"required,uuid"`
	Reason       string `json:"reason" binding:"required,max=1000"`
}

// QuarantineRelease records the verification even after the device takes new work.
type QuarantineRelease struct {
	ID               int64     `json:"id"`
	DeviceID         int64     `json:"deviceId"`
	OccurrenceID     string    `json:"occurrenceId" gorm:"type:uuid"`
	Holder           string    `json:"holder"`
	AcquiredAt       time.Time `json:"acquiredAt"`
	QuarantineReason string    `json:"quarantineReason"`
	ReleasedBy       int64     `json:"releasedBy"`
	Reason           string    `json:"reason"`
	ReleasedAt       time.Time `json:"releasedAt"`
}

// TableName implements gorm's tabler.
func (QuarantineRelease) TableName() string { return "device_quarantine_releases" }

// LeaseHistory is the current lease and a page of previous manual releases.
type LeaseHistory struct {
	Lease    *Lease                         `json:"lease"`
	Releases page.Result[QuarantineRelease] `json:"releases"`
}

// History returns the current holder, if any, and verified releases, newest first.
func (s *Leases) History(ctx context.Context, deviceID int64, q page.Query) (LeaseHistory, error) {
	db := s.db.WithContext(ctx)
	var current Lease
	var out LeaseHistory
	err := db.Take(&current, "device_id = ?", deviceID).Error
	if err == nil {
		out.Lease = &current
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return LeaseHistory{}, fmt.Errorf("access: current lease: %w", err)
	}
	out.Releases, err = database.Paginate[QuarantineRelease](db.Model(&QuarantineRelease{}).
		Where("device_id = ?", deviceID).Order("id DESC"), q)
	return out, err
}

// ClearQuarantine records the operator's evidence and releases precisely the reviewed occurrence.
func (s *Leases) ClearQuarantine(ctx context.Context, actor, deviceID int64, in ReleaseInput) (QuarantineRelease, error) {
	reason := strings.TrimSpace(in.Reason)
	if actor <= 0 || in.OccurrenceID == "" || reason == "" || utf8.RuneCountInString(reason) > 1000 {
		return QuarantineRelease{}, apperr.ErrInvalid
	}
	var receipt QuarantineRelease
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var lease Lease
		res := tx.Clauses(clause.Returning{}).
			Where("device_id = ? AND occurrence_id = ? AND state = ?", deviceID, in.OccurrenceID, LeaseQuarantined).Delete(&lease)
		if err := database.Affected(res, ErrQuarantineChanged); err != nil {
			return err
		}
		receipt = QuarantineRelease{DeviceID: deviceID, OccurrenceID: lease.OccurrenceID, Holder: lease.Holder,
			AcquiredAt: lease.AcquiredAt, QuarantineReason: lease.Reason, ReleasedBy: actor, Reason: reason, ReleasedAt: s.now()}
		if err := tx.Create(&receipt).Error; err != nil {
			return fmt.Errorf("access: record quarantine release: %w", err)
		}
		return nil
	})
	if err != nil {
		return QuarantineRelease{}, err
	}
	return receipt, nil
}

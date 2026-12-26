package device

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lib/pq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/motor/internal/platform/apperr"
)

// IdentityConfirmation binds the operator's decision to a specific discovery.
type IdentityConfirmation struct {
	Version            int64  `json:"version" binding:"required,gt=0"`
	IdentityGeneration int64  `json:"identityGeneration" binding:"required,gt=0"`
	Serial             string `json:"serial" binding:"required,max=512"`
	Reason             string `json:"reason" binding:"required,max=2000"`
}

// ConfirmIdentity retires the reviewed identity and records the operator's
// decision. A new generation must be discovered and activated independently.
func (s *Service) ConfirmIdentity(ctx context.Context, actor, id int64, in IdentityConfirmation) (Device, error) {
	in.Serial, in.Reason = strings.TrimSpace(in.Serial), strings.TrimSpace(in.Reason)
	if actor <= 0 || id <= 0 || in.Version <= 0 || in.IdentityGeneration <= 0 || in.Serial == "" || in.Reason == "" {
		return Device{}, apperr.ErrInvalid
	}
	var result Device
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var cur Device
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&cur, id).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrNotFound
			}
			return fmt.Errorf("device: read identity: %w", err)
		}
		if !cur.IdentityConflict || cur.Version != in.Version || cur.PendingSerial != in.Serial || cur.IdentityGeneration != in.IdentityGeneration {
			return ErrConflict
		}
		var leased bool
		if err := tx.Raw("SELECT EXISTS (SELECT 1 FROM device_leases WHERE device_id = ?)", id).Scan(&leased).Error; err != nil {
			return fmt.Errorf("device: check identity lease: %w", err)
		}
		if leased {
			return ErrConflict
		}
		history := tx.Exec(`INSERT INTO device_identity_confirmations
			(device_id,generation,ip,previous_serial,accepted_serial,confirmed_by,reason)
			VALUES (?,?,?,?,?,?,?)`, id, cur.IdentityGeneration, cur.IP, cur.Serial, in.Serial, actor, in.Reason)
		if history.Error != nil {
			return fmt.Errorf("device: record confirmation: %w", history.Error)
		}
		if history.RowsAffected != 1 {
			return ErrConflict
		}
		res := tx.Model(&Device{}).Where("id = ? AND version = ? AND identity_generation = ? AND identity_conflict AND pending_serial = ?", id, in.Version, in.IdentityGeneration, in.Serial).
			Updates(replacementFields(cur, actor, in.Serial))
		if res.Error != nil {
			return fmt.Errorf("device: confirm identity: %w", res.Error)
		}
		if res.RowsAffected != 1 {
			return ErrConflict
		}
		if err := tx.Take(&result, id).Error; err != nil {
			return fmt.Errorf("device: reload identity: %w", err)
		}
		return nil
	})
	if err != nil {
		return Device{}, err
	}
	return result, nil
}

func replacementFields(cur Device, actor int64, serial string) map[string]any {
	fields := map[string]any{
		"identity_generation": gorm.Expr("identity_generation + 1"), "identity_conflict": false,
		"pending_serial": "", "serial": serial, "version": gorm.Expr("version + 1"), "updated_by": actor, "updated_at": time.Now(),
		"status": StatusPending, "name": "", "hostname": "", "vendor": "", "model": "", "os": "", "os_version": "",
		"location": "", "contact": "", "description": "", "mac": "", "source_tags": pq.StringArray{},
		"first_seen_at": nil, "last_discovered_at": nil, "last_synced_at": nil,
	}
	if cur.GroupSource == SourceAuto {
		fields["group_id"] = nil
	}
	if cur.ClassificationSource == SourceAuto {
		fields["role"], fields["type"] = "other", "other"
	}
	return fields
}

// A conflict sticks until an operator confirms the latest serial. An
// incomplete later discovery invalidates an older confirmation candidate.
func markIdentityConflict(tx *gorm.DB, cur Device, serial string) error {
	res := tx.Model(&Device{}).Where("id = ? AND version = ?", cur.ID, cur.Version).Updates(map[string]any{
		"identity_conflict": true, "pending_serial": serial, "version": gorm.Expr("version + 1"),
	})
	if res.Error != nil {
		return fmt.Errorf("device: mark identity conflict: %w", res.Error)
	}
	if res.RowsAffected != 1 {
		return ErrConflict
	}
	return nil
}

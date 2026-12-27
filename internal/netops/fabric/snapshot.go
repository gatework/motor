package fabric

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	fabricdevice "github.com/gatework/fabric/device"
	"github.com/gatework/netops/v2/evidence"
)

// finishSnapshot runs under the lease release or recovery transaction. The
// target lock gives a recovered worker no second chance to publish a batch.
func (s *Service) finishSnapshot(tx *gorm.DB, c Collection, tg CollectionTarget, sw *fabricdevice.Switch, snap observationsByDimension, code string) error {
	var current CollectionTarget
	err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&current, "id = ? AND collection_id = ?", tg.ID, c.ID).Error
	if err != nil {
		return fmt.Errorf("fabric: lock collection target %d: %w", tg.ID, err)
	}
	if current.Status != TargetRunning && current.Status != TargetPending {
		return nil
	}
	live, err := currentScope(tx, c, current)
	if err != nil {
		return err
	}
	if !live {
		code = "scope_changed"
	}
	now := s.now()
	dims := dimensions(c.Mode)
	if code != "" {
		sw = nil
		snap = make(observationsByDimension, len(dims))
		for _, dim := range dims {
			snap[dim] = collectedDimension{status: evidence.StatusFailed, at: now, issues: []evidence.Issue{{Code: code}}}
		}
	}
	if err := storeSnapshot(tx, c, current, snap, live, now); err != nil {
		return err
	}
	status, issue := snapshotOutcome(snap, dims)
	if live && c.Mode == ModeAll && sw != nil && sw.Configured() {
		if err := acknowledgeRefresh(tx, c, tg, sw.Config); err != nil {
			return err
		}
	}
	out := CollectionTarget{Status: status, ErrorCode: issue, FinishedAt: &now, Capacity: capacityUsages(sw)}
	if err := tx.Model(&CollectionTarget{}).Where("id = ?", tg.ID).
		Select("status", "error_code", "finished_at", "capacity").Updates(&out).Error; err != nil {
		return fmt.Errorf("fabric: finish collection target %d: %w", tg.ID, err)
	}
	return nil
}

// Keep the assignment and inventory stable until publication commits.
func currentScope(tx *gorm.DB, c Collection, tg CollectionTarget) (bool, error) {
	var row struct{ ID int64 }
	err := tx.Table("fabric_members AS m").Select("d.id").
		Joins("JOIN devices d ON d.id = m.device_id").
		Where("m.device_id = ? AND m.fabric_id = ? AND m.generation = ?", tg.DeviceID, c.FabricID, tg.MemberGeneration).
		Where("d.identity_generation = ? AND NOT d.identity_conflict AND d.ip = ?::inet AND d.name = ?", tg.IdentityGeneration, tg.DeviceIP, tg.DeviceName).
		Clauses(clause.Locking{Strength: "SHARE"}).Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("fabric: check collection scope %d: %w", tg.ID, err)
	}
	return true, nil
}

// storeSnapshot journals each dimension before updating the read projection.
// Failures may retain usable data only within the very same assignment.
func storeSnapshot(tx *gorm.DB, c Collection, tg CollectionTarget, snap observationsByDimension, live bool, now time.Time) error {
	if live {
		if err := tx.Where("device_id = ? AND (collection_id IS NULL OR (fabric_id, member_generation, identity_generation) <> (?, ?, ?))",
			tg.DeviceID, c.FabricID, tg.MemberGeneration, tg.IdentityGeneration).Delete(&Observation{}).Error; err != nil {
			return fmt.Errorf("fabric: invalidate old observations %d: %w", tg.DeviceID, err)
		}
	}
	for _, dim := range dimensions(c.Mode) {
		o := snap[dim]
		if o.at.IsZero() {
			o.at = now
		}
		facts, err := json.Marshal(o.facts)
		if err != nil {
			return fmt.Errorf("fabric: encode %s facts: %w", dim, err)
		}
		body, err := json.Marshal(storedObservation{Format: observationFormat, Facts: facts, Issues: o.issues})
		if err != nil {
			return fmt.Errorf("fabric: encode observation %s: %w", dim, err)
		}
		if err := tx.Exec(`INSERT INTO fabric_observation_attempts
			(collection_id, device_id, dimension, fabric_id, member_generation, identity_generation, status, observation, observed_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?::jsonb, ?)`,
			c.ID, tg.DeviceID, dim, c.FabricID, tg.MemberGeneration, tg.IdentityGeneration, o.status, string(body), o.at).Error; err != nil {
			return fmt.Errorf("fabric: record attempt %d/%s: %w", tg.ID, dim, err)
		}
		if !live {
			continue
		}
		row := Observation{DeviceID: tg.DeviceID, Dimension: string(dim), FabricID: c.FabricID,
			MemberGeneration: tg.MemberGeneration, IdentityGeneration: tg.IdentityGeneration,
			CollectionID: &c.ID, Data: body, Status: string(o.status), ObservedAt: o.at,
			AttemptCollectionID: &c.ID, AttemptStatus: string(o.status), AttemptedAt: o.at}
		if err := publishObservation(tx, row); err != nil {
			return err
		}
	}
	return nil
}

func publishObservation(tx *gorm.DB, row Observation) error {
	columns := []string{"attempt_collection_id", "attempt_status", "attempted_at"}
	if row.Status != string(evidence.StatusFailed) {
		columns = append(columns, "collection_id", "status", "observed_at", "observation")
	}
	err := tx.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "device_id"}, {Name: "dimension"}},
		DoUpdates: clause.AssignmentColumns(columns),
		Where: clause.Where{Exprs: []clause.Expression{gorm.Expr(`
			EXCLUDED.attempt_collection_id > COALESCE(fabric_observations.attempt_collection_id, 0)
			AND EXCLUDED.attempted_at >= fabric_observations.attempted_at
			AND EXCLUDED.fabric_id = fabric_observations.fabric_id
			AND EXCLUDED.member_generation = fabric_observations.member_generation
			AND EXCLUDED.identity_generation = fabric_observations.identity_generation`)}},
	}).Create(&row).Error
	if err != nil {
		return fmt.Errorf("fabric: publish observation %d/%s: %w", row.DeviceID, row.Dimension, err)
	}
	return nil
}

package wireless

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/lib/pq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const insertBatch = 500

var errCollectionFinished = errors.New("wireless: collection already finished")

// store applies a collection's complete dimensions, records coverage and
// finishes the collection, all in one transaction. Incomplete dimensions
// leave the stored facts as they were.
func (s *Service) store(ctx context.Context, c Collection, o observed) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// Claim the terminal transition before projecting facts. A late worker must
		// leave a recovered collection and newer evidence untouched.
		if err := finish(tx, c.ID, o.status(), o.errorCode(), o.results, o.at); err != nil {
			return err
		}
		requested := func(d string) bool { return slices.Contains(c.Dimensions, d) && o.complete(d) }
		if requested(DimAccessPoints) {
			if err := storeAPs(tx, c.ControllerID, o); err != nil {
				return err
			}
		}
		for _, r := range []struct {
			dim   string
			model any
			rows  func() any
		}{
			{DimRadios, &Radio{}, func() any { return o.radios(c.ControllerID) }},
			{DimBSSes, &BSS{}, func() any { return o.bsses(c.ControllerID) }},
			{DimClients, &Client{}, func() any { return o.clients(c.ControllerID) }},
		} {
			if requested(r.dim) {
				if err := replace(tx, c.ControllerID, r.model, r.rows()); err != nil {
					return err
				}
			}
		}
		if slices.Contains(c.Dimensions, DimLLDP) {
			if err := storeNeighbors(tx, c, o); err != nil {
				return err
			}
		}
		return storeCoverage(tx, c, o)
	})
}

// storeAPs upserts the observed APs by name and marks every other AP of
// the controller absent. Operator fields and version are not touched.
func storeAPs(tx *gorm.DB, controllerID int64, o observed) error {
	rows := o.accessPoints(controllerID)
	if len(rows) > 0 {
		err := tx.Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "controller_id"}, {Name: "name"}},
			DoUpdates: clause.AssignmentColumns([]string{
				"ap_id", "model", "serial", "group_name", "mac", "management_ip", "status", "os_version",
				"client_count", "uptime_seconds", "details", "present", "observed_at",
			}),
		}).CreateInBatches(&rows, insertBatch).Error
		if err != nil {
			return fmt.Errorf("wireless: store aps %d: %w", controllerID, err)
		}
	}
	err := tx.Model(&AccessPoint{}).Where("controller_id = ? AND observed_at <> ? AND present", controllerID, o.at).
		Update("present", false).Error
	if err != nil {
		return fmt.Errorf("wireless: mark absent aps %d: %w", controllerID, err)
	}
	return nil
}

// replace swaps a controller's rows of one resource for the observed ones.
func replace(tx *gorm.DB, controllerID int64, model, rows any) error {
	if err := tx.Where("controller_id = ?", controllerID).Delete(model).Error; err != nil {
		return fmt.Errorf("wireless: clear %T %d: %w", model, controllerID, err)
	}
	res := tx.CreateInBatches(rows, insertBatch)
	if res.Error != nil {
		return fmt.Errorf("wireless: store %T %d: %w", model, controllerID, res.Error)
	}
	return nil
}

// storeNeighbors records the LLDP neighbors of each selected AP whose read
// was complete; an AP with no neighbors gets an empty list.
func storeNeighbors(tx *gorm.DB, c Collection, o observed) error {
	for _, name := range c.APNames {
		n, ok := o.lldp[name]
		if !ok {
			continue
		}
		if n == nil {
			n = []Neighbor{}
		}
		err := tx.Model(&AccessPoint{}).Where("controller_id = ? AND name = ?", c.ControllerID, name).
			Updates(map[string]any{"neighbors": jsonValue(n), "neighbors_at": o.at}).Error
		if err != nil {
			return fmt.Errorf("wireless: store neighbors %d: %w", c.ControllerID, err)
		}
	}
	return nil
}

func storeCoverage(tx *gorm.DB, c Collection, o observed) error {
	if len(o.results) == 0 {
		return nil
	}
	rows := make([]Coverage, 0, len(o.results))
	for _, r := range o.results {
		cov := Coverage{
			ControllerID: c.ControllerID, Dimension: r.Dimension, Status: r.Status, RecordCount: r.Count,
			Issues: pq.StringArray(r.Issues), CollectionID: &c.ID, ObservedAt: o.at,
		}
		if r.Status == "complete" {
			cov.CompleteAt = &o.at
			if r.Dimension == DimClients {
				cov.ControllerSerialDigest = o.serialDigest
			}
		}
		rows = append(rows, cov)
	}
	update := clause.AssignmentColumns([]string{"status", "record_count", "issues", "collection_id", "observed_at", "controller_serial_digest"})
	update = append(update, clause.Assignment{
		Column: clause.Column{Name: "complete_at"},
		Value:  gorm.Expr("COALESCE(excluded.complete_at, wireless_coverage.complete_at)"),
	})
	err := tx.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "controller_id"}, {Name: "dimension"}},
		DoUpdates: update,
	}).Create(&rows).Error
	if err != nil {
		return fmt.Errorf("wireless: store coverage %d: %w", c.ControllerID, err)
	}
	return nil
}

// finish records a running collection's outcome.
func finish(tx *gorm.DB, id int64, status CollectionStatus, code string, results []DimensionResult, at time.Time) error {
	if results == nil {
		results = []DimensionResult{}
	}
	res := tx.Model(&Collection{}).Where("id = ? AND status = ?", id, CollectionRunning).Updates(map[string]any{
		"status": status, "error_code": code, "results": jsonValue(results), "finished_at": at,
	})
	if res.Error != nil {
		return fmt.Errorf("wireless: finish collection %d: %w", id, res.Error)
	}
	if res.RowsAffected != 1 {
		return errCollectionFinished
	}
	return nil
}

// errorCode is the code shown for a failed collection.
func (o *observed) errorCode() string {
	if o.status() != CollectionFailed {
		return ""
	}
	if o.sessionCode != "" {
		return o.sessionCode
	}
	for _, r := range o.results {
		if len(r.Issues) > 0 {
			return r.Issues[0]
		}
	}
	return "collection_failed"
}

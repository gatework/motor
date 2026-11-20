package wireless

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"gorm.io/gorm"

	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/database"
)

// Field limits of operator metadata.
const (
	maxShortField = 255
	maxNotes      = 10000
)

// ManagementInput is what operators record about an AP.
type ManagementInput struct {
	Version  int64  `json:"version" binding:"required,gt=0"`
	Alias    string `json:"alias" binding:"max=255"`
	Location string `json:"location" binding:"max=255"`
	Owner    string `json:"owner" binding:"max=255"`
	Notes    string `json:"notes" binding:"max=10000"`
}

// NeighborInput associates an AP with the switch port it is cabled to. A
// nil DeviceID clears the association.
type NeighborInput struct {
	Version   int64  `json:"version" binding:"required,gt=0"`
	DeviceID  *int64 `json:"deviceId" binding:"omitempty,gt=0"`
	Interface string `json:"interface" binding:"max=255"`
}

// UpdateManagement changes an AP's operator metadata at its version.
func (s *Service) UpdateManagement(ctx context.Context, actor, id int64, in ManagementInput) (AccessPoint, error) {
	err := s.updateAP(ctx, actor, id, in.Version, map[string]any{
		"alias": strings.TrimSpace(in.Alias), "location": strings.TrimSpace(in.Location),
		"owner": strings.TrimSpace(in.Owner), "notes": in.Notes,
	})
	if err != nil {
		return AccessPoint{}, err
	}
	return s.ap(ctx, id)
}

// Associate records or clears an AP's uplink switch port at its version.
func (s *Service) Associate(ctx context.Context, actor, id int64, in NeighborInput) (AccessPoint, error) {
	iface := strings.TrimSpace(in.Interface)
	if in.DeviceID == nil {
		iface = ""
	} else if _, err := s.inventory.Get(ctx, *in.DeviceID); err != nil {
		if errors.Is(err, device.ErrNotFound) {
			return AccessPoint{}, ErrNeighborDevice
		}
		return AccessPoint{}, fmt.Errorf("wireless: neighbor device: %w", err)
	}
	err := s.updateAP(ctx, actor, id, in.Version, map[string]any{"neighbor_device_id": in.DeviceID, "neighbor_interface": iface})
	if err != nil {
		return AccessPoint{}, err
	}
	return s.ap(ctx, id)
}

// updateAP writes operator columns of one AP, checking its version.
func (s *Service) updateAP(ctx context.Context, actor, id, version int64, values map[string]any) error {
	return updateAPWith(s.db.WithContext(ctx), actor, id, version, values, s.now())
}

func updateAPWith(db *gorm.DB, actor, id, version int64, values map[string]any, now any) error {
	values["version"] = gorm.Expr("version + 1")
	values["updated_by"] = actor
	values["updated_at"] = now
	res := db.Model(&AccessPoint{}).Where("id = ? AND version = ?", id, version).Updates(values)
	if res.Error != nil {
		if database.IsForeignKey(res.Error) {
			return ErrNeighborDevice
		}
		return fmt.Errorf("wireless: update ap %d: %w", id, res.Error)
	}
	if res.RowsAffected > 0 {
		return nil
	}
	var n int64
	if err := db.Model(&AccessPoint{}).Where("id = ?", id).Count(&n).Error; err != nil {
		return fmt.Errorf("wireless: ap %d: %w", id, err)
	}
	if n == 0 {
		return ErrAPNotFound
	}
	return ErrConflict
}

// ImportRow changes the metadata of one AP. Nil fields keep their value.
type ImportRow struct {
	ID       int64   `json:"id"`
	Version  int64   `json:"version"`
	Alias    *string `json:"alias"`
	Location *string `json:"location"`
	Owner    *string `json:"owner"`
	Notes    *string `json:"notes"`
}

// ImportInput is a metadata import: CSV content with an id and version
// column (as the AP export writes), or JSON rows.
type ImportInput struct {
	Content string      `json:"content" binding:"max=10485760"`
	Rows    []ImportRow `json:"rows" binding:"max=10000"`
}

// ImportError is why one row cannot be imported. Row is 1-based, counting
// data rows only.
type ImportError struct {
	Row    int    `json:"row"`
	ID     int64  `json:"id"`
	Reason string `json:"reason"`
}

// ImportResult summarises an import preview or commit.
type ImportResult struct {
	Rows      int           `json:"rows"`
	Changed   int           `json:"changed"`
	Unchanged int           `json:"unchanged"`
	Errors    []ImportError `json:"errors"`
	Committed bool          `json:"committed"`
}

// PreviewImport validates an import without changing anything.
func (s *Service) PreviewImport(ctx context.Context, in ImportInput) (ImportResult, error) {
	rows, err := importRows(in)
	if err != nil {
		return ImportResult{}, err
	}
	res, _, err := s.checkImport(ctx, s.db.WithContext(ctx), rows)
	return res, err
}

// CommitImport applies an import in one transaction: every row or none.
// Any invalid or stale row rejects the whole import; the result then lists
// the errors and Committed is false.
func (s *Service) CommitImport(ctx context.Context, actor int64, in ImportInput) (ImportResult, error) {
	rows, err := importRows(in)
	if err != nil {
		return ImportResult{}, err
	}
	var out ImportResult
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		res, changes, err := s.checkImport(ctx, tx, rows)
		if err != nil {
			return err
		}
		out = res
		if len(res.Errors) > 0 {
			return errRejected
		}
		now := s.now()
		for _, c := range changes {
			if err := updateAPWith(tx, actor, c.id, c.version, c.values, now); err != nil {
				if errors.Is(err, ErrConflict) || errors.Is(err, ErrAPNotFound) {
					return ErrImportRejected
				}
				return err
			}
		}
		return nil
	})
	if errors.Is(err, errRejected) {
		return out, nil
	}
	if err != nil {
		return ImportResult{}, err
	}
	out.Committed = true
	return out, nil
}

// errRejected rolls back an import whose rows have errors.
var errRejected = errors.New("wireless: import has errors")

type importChange struct {
	id, version int64
	values      map[string]any
}

// checkImport validates rows against the stored APs and returns the
// changes they make.
func (s *Service) checkImport(ctx context.Context, db *gorm.DB, rows []ImportRow) (ImportResult, []importChange, error) {
	out := ImportResult{Rows: len(rows), Errors: []ImportError{}}
	ids := make([]int64, 0, len(rows))
	for _, r := range rows {
		ids = append(ids, r.ID)
	}
	current := make(map[int64]AccessPoint, len(ids))
	for start := 0; start < len(ids); start += 1000 {
		var aps []AccessPoint
		if err := db.WithContext(ctx).Select("id, version, alias, location, owner, notes").
			Where("id IN ?", ids[start:min(start+1000, len(ids))]).Find(&aps).Error; err != nil {
			return ImportResult{}, nil, fmt.Errorf("wireless: import aps: %w", err)
		}
		for _, ap := range aps {
			current[ap.ID] = ap
		}
	}
	seen := map[int64]bool{}
	var changes []importChange
	for i, r := range rows {
		ap, ok := current[r.ID]
		reason := ""
		switch {
		case r.ID <= 0 || !ok:
			reason = "ap_not_found"
		case seen[r.ID]:
			reason = "duplicate_id"
		case r.Version != ap.Version:
			reason = "version_conflict"
		}
		if reason == "" {
			reason = invalidFields(r)
		}
		seen[r.ID] = true
		if reason != "" {
			out.Errors = append(out.Errors, ImportError{Row: i + 1, ID: r.ID, Reason: reason})
			continue
		}
		if values := changed(ap, r); len(values) > 0 {
			changes = append(changes, importChange{id: r.ID, version: r.Version, values: values})
			out.Changed++
		} else {
			out.Unchanged++
		}
	}
	return out, changes, nil
}

func invalidFields(r ImportRow) string {
	for _, f := range []struct {
		v     *string
		limit int
	}{{r.Alias, maxShortField}, {r.Location, maxShortField}, {r.Owner, maxShortField}, {r.Notes, maxNotes}} {
		if f.v != nil && (!utf8.ValidString(*f.v) || utf8.RuneCountInString(*f.v) > f.limit) {
			return "field_invalid"
		}
	}
	return ""
}

// changed returns the columns a row changes.
func changed(ap AccessPoint, r ImportRow) map[string]any {
	values := map[string]any{}
	for _, f := range []struct {
		column string
		cur    string
		next   *string
		trim   bool
	}{
		{"alias", ap.Alias, r.Alias, true}, {"location", ap.Location, r.Location, true},
		{"owner", ap.Owner, r.Owner, true}, {"notes", ap.Notes, r.Notes, false},
	} {
		if f.next == nil {
			continue
		}
		v := *f.next
		if f.trim {
			v = strings.TrimSpace(v)
		}
		if v != f.cur {
			values[f.column] = v
		}
	}
	return values
}

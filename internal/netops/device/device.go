package device

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/page"
)

// Errors returned by the device package.
var (
	ErrNotFound      = apperr.New(apperr.KindNotFound, "device.not_found", "设备不存在")
	ErrConflict      = apperr.New(apperr.KindConflict, "device.version_conflict", "设备已被修改，请刷新后重试")
	ErrGroupNotFound = apperr.New(apperr.KindNotFound, "device.group_not_found", "设备分组不存在")
)

// Filter selects devices for a list or an export.
type Filter struct {
	page.Query

	Tag       string `form:"tag"`
	Keyword   string `form:"keyword"`
	Vendor    string `form:"vendor"`
	Model     string `form:"model"`
	Role      string `form:"role"`
	Type      string `form:"type"`
	Status    Status `form:"status"`
	GroupID   int64  `form:"groupId"`
	Ungrouped bool   `form:"ungrouped"`
}

// Update is what operators may change on a device.
type Update struct {
	Version              int64    `json:"version" binding:"required,gt=0"`
	GroupID              *int64   `json:"groupId"`
	GroupSource          Source   `json:"groupSource" binding:"required,oneof=auto manual"`
	Role                 string   `json:"role" binding:"max=64"`
	Type                 string   `json:"type" binding:"max=64"`
	ClassificationSource Source   `json:"classificationSource" binding:"required,oneof=auto manual"`
	Status               Status   `json:"status" binding:"required,oneof=pending active maintenance disabled retired"`
	Owner                string   `json:"owner" binding:"max=128"`
	ContactEmail         string   `json:"contactEmail" binding:"omitempty,email,max=254"`
	ContactPhone         string   `json:"contactPhone" binding:"max=64"`
	Tags                 []string `json:"tags" binding:"max=32,dive,max=64"`
	Notes                string   `json:"notes" binding:"max=10000"`
}

// Options are the distinct values the list filters offer.
type Options struct {
	Vendors []string `json:"vendors"`
	Models  []string `json:"models"`
	Roles   []string `json:"roles"`
	Types   []string `json:"types"`
}

// Service manages the device inventory.
type Service struct {
	db         *gorm.DB
	classifier Classifier
}

// NewService returns the device service.
func NewService(db *gorm.DB) *Service {
	return &Service{db: db, classifier: NewClassifier()}
}

// List returns one page of devices ordered by IP.
func (s *Service) List(ctx context.Context, f Filter) (page.Result[Device], error) {
	res, err := database.Paginate[Device](s.filtered(ctx, f).Order("ip"), f.Query)
	if err != nil {
		return page.Result[Device]{}, fmt.Errorf("device: list: %w", err)
	}
	return res, nil
}

// All returns every device matching f, for export. The result is bounded
// by the inventory size, which is the size of the managed network.
func (s *Service) All(ctx context.Context, f Filter) ([]Device, error) {
	var out []Device
	if err := s.filtered(ctx, f).Order("ip").Find(&out).Error; err != nil {
		return nil, fmt.Errorf("device: export: %w", err)
	}
	return out, nil
}

// Get returns one device.
func (s *Service) Get(ctx context.Context, id int64) (Device, error) {
	var d Device
	err := s.inventory(ctx).Where("devices.id = ?", id).Take(&d).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Device{}, ErrNotFound
	}
	if err != nil {
		return Device{}, fmt.Errorf("device: get %d: %w", id, err)
	}
	return d, nil
}

// Update changes the operator-owned fields of a device. Setting a source
// back to "auto" recomputes the field from the discovered name or, when empty, the serial number.
func (s *Service) Update(ctx context.Context, actor, id int64, in Update) (Device, error) {
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var cur Device
		if err := tx.Take(&cur, id).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrNotFound
			}
			return fmt.Errorf("device: load %d: %w", id, err)
		}
		matchName := identity(Facts{Name: cur.Name, Serial: cur.Serial})
		groupID := in.GroupID
		if in.GroupSource == SourceAuto {
			groups, err := loadGroups(tx)
			if err != nil {
				return err
			}
			groupID = matchGroup(groups, matchName, cur.GroupID)
		}
		class := Classification{Role: in.Role, Type: in.Type}
		if in.ClassificationSource == SourceAuto {
			class = s.classifier.Classify(matchName)
		}
		res := tx.Model(&Device{}).Where("id = ? AND version = ?", id, in.Version).Updates(map[string]any{
			"group_id": groupID, "group_source": in.GroupSource,
			"role": class.Role, "type": class.Type, "classification_source": in.ClassificationSource,
			"status": in.Status, "owner": in.Owner, "contact_email": in.ContactEmail,
			"contact_phone": in.ContactPhone, "tags": pq.StringArray(nonNil(in.Tags)), "notes": in.Notes,
			"version": gorm.Expr("version + 1"), "updated_by": actor, "updated_at": time.Now(),
		})
		if res.Error != nil {
			if database.IsForeignKey(res.Error) {
				return ErrGroupNotFound
			}
			return fmt.Errorf("device: update %d: %w", id, res.Error)
		}
		if res.RowsAffected == 0 {
			return ErrConflict
		}
		return nil
	})
	if err != nil {
		return Device{}, err
	}
	return s.Get(ctx, id)
}

// Version identifies the inventory revision selected by the operator.
type Version struct {
	ID      int64 `json:"id" binding:"gt=0"`
	Version int64 `json:"version" binding:"gt=0"`
}

// GroupAssignment applies one grouping policy to the selected revisions.
type GroupAssignment struct {
	Devices     []Version `json:"devices" binding:"required,min=1,max=1000,unique=ID,dive"`
	GroupSource Source    `json:"groupSource" binding:"required,oneof=auto manual"`
	GroupID     *int64    `json:"groupId" binding:"omitempty,gt=0"`
}

// AssignGroup atomically pins or recomputes a batch of inventory assignments.
func (s *Service) AssignGroup(ctx context.Context, actor int64, in GroupAssignment) (int64, error) {
	if in.GroupSource != SourceManual && in.GroupSource != SourceAuto || in.GroupSource == SourceAuto && in.GroupID != nil {
		return 0, apperr.ErrInvalid
	}
	versions := make(map[int64]int64, len(in.Devices))
	ids := make([]int64, len(in.Devices))
	for i, d := range in.Devices {
		ids[i], versions[d.ID] = d.ID, d.Version
	}
	if len(ids) == 0 || len(versions) != len(ids) {
		return 0, apperr.ErrInvalid
	}
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var rows []Device
		if err := tx.Select("id, version, name, serial, group_id").Where("id IN ?", ids).
			Order("id").Clauses(clause.Locking{Strength: "UPDATE"}).Find(&rows).Error; err != nil {
			return fmt.Errorf("device: lock assignments: %w", err)
		}
		if len(rows) != len(ids) {
			return ErrNotFound
		}
		var groups []Group
		if in.GroupSource == SourceAuto {
			var err error
			if groups, err = loadGroups(tx); err != nil {
				return err
			}
		}
		return writeAssignments(tx, actor, in, rows, groups, versions)
	})
	if err != nil {
		return 0, err
	}
	return int64(len(ids)), nil
}

// Options returns the distinct vendors, models, roles and types.
func (s *Service) Options(ctx context.Context) (Options, error) {
	out := Options{}
	for _, c := range []struct {
		column string
		dst    *[]string
	}{{"vendor", &out.Vendors}, {"model", &out.Models}, {"role", &out.Roles}, {"type", &out.Types}} {
		err := s.db.WithContext(ctx).Model(&Device{}).Where(c.column+" <> ''").
			Distinct().Order(c.column).Pluck(c.column, c.dst).Error
		if err != nil {
			return Options{}, fmt.Errorf("device: options %s: %w", c.column, err)
		}
		if *c.dst == nil {
			*c.dst = []string{}
		}
	}
	return out, nil
}

// Lookup returns the devices with the given IDs, keyed by ID. Other
// domains use it to show device names next to their own records.
func (s *Service) Lookup(ctx context.Context, ids []int64) (map[int64]Device, error) {
	out := make(map[int64]Device, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	var rows []Device
	if err := s.db.WithContext(ctx).Where("id IN ?", ids).Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("device: lookup: %w", err)
	}
	for _, d := range rows {
		out[d.ID] = d
	}
	return out, nil
}

func (s *Service) inventory(ctx context.Context) *gorm.DB {
	return s.db.WithContext(ctx).Model(&Device{}).Select("devices.*, coalesce(g.name, '') AS group_name").Joins("LEFT JOIN device_groups g ON g.id = devices.group_id")
}

func (s *Service) filtered(ctx context.Context, f Filter) *gorm.DB {
	q := s.inventory(ctx)
	if f.Tag != "" {
		q = q.Where("? = ANY(tags)", f.Tag)
	}
	if f.Keyword != "" {
		like := database.Like(f.Keyword)
		q = q.Where("devices.name ILIKE ? OR hostname ILIKE ? OR host(ip) LIKE ? OR serial ILIKE ?", like, like, like, like)
	}
	for _, c := range []struct{ col, v string }{
		{"vendor", f.Vendor}, {"model", f.Model}, {"role", f.Role}, {"type", f.Type}, {"status", string(f.Status)},
	} {
		if c.v != "" {
			q = q.Where(c.col+" = ?", c.v)
		}
	}
	switch {
	case f.Ungrouped:
		q = q.Where("group_id IS NULL")
	case f.GroupID > 0:
		q = q.Where("group_id IN (WITH RECURSIVE sub AS (SELECT id FROM device_groups WHERE id = ? "+
			"UNION ALL SELECT g.id FROM device_groups g JOIN sub ON g.parent_id = sub.id) SELECT id FROM sub)", f.GroupID)
	}
	return q
}

func writeAssignments(tx *gorm.DB, actor int64, in GroupAssignment, rows []Device, groups []Group, versions map[int64]int64) error {
	ids := make([]int64, len(rows))
	groupIDs := make([]int64, len(rows))
	revisions := make([]int64, len(rows))
	for i, row := range rows {
		if row.Version != versions[row.ID] {
			return ErrConflict
		}
		groupID := in.GroupID
		if in.GroupSource == SourceAuto {
			groupID = matchGroup(groups, identity(Facts{Name: row.Name, Serial: row.Serial}), row.GroupID)
		}
		ids[i], revisions[i] = row.ID, row.Version
		if groupID != nil {
			groupIDs[i] = *groupID
		}
	}
	res := tx.Exec(`UPDATE devices d SET group_id = NULLIF(a.group_id, 0), group_source = ?,
		updated_at = now(), updated_by = ?, version = d.version + 1
		FROM unnest(?::bigint[], ?::bigint[], ?::bigint[]) AS a(id,version,group_id)
		WHERE d.id = a.id AND d.version = a.version`, in.GroupSource, actor, pq.Array(ids), pq.Array(revisions), pq.Array(groupIDs))
	if database.IsForeignKey(res.Error) {
		return ErrGroupNotFound
	}
	if res.Error != nil {
		return fmt.Errorf("device: assign group: %w", res.Error)
	}
	if res.RowsAffected != int64(len(rows)) {
		return ErrConflict
	}
	return nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

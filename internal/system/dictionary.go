package system

import (
	"context"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/page"
)

// Errors returned by dictionary management.
var (
	ErrDictionaryNotFound = apperr.New(apperr.KindNotFound, "system.dictionary_not_found", "字典不存在")
	ErrEntryNotFound      = apperr.New(apperr.KindNotFound, "system.dictionary_entry_not_found", "字典项不存在")
	ErrDictionaryCode     = apperr.New(apperr.KindConflict, "system.dictionary_code_taken", "字典编码已存在")
	ErrEntryValue         = apperr.New(apperr.KindConflict, "system.dictionary_value_taken", "字典值已存在")
)

// Status is whether a dictionary or entry is in use.
type Status string

// Statuses.
const (
	StatusActive   Status = "active"
	StatusDisabled Status = "disabled"
)

// Dictionary is a named list of options, such as device roles.
type Dictionary struct {
	ID        int64     `json:"id"`
	Code      string    `json:"code"`
	Name      string    `json:"name"`
	Status    Status    `json:"status"`
	Remark    string    `json:"remark"`
	CreatedBy *int64    `json:"-"`
	UpdatedBy *int64    `json:"-"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// TableName implements gorm's tabler.
func (Dictionary) TableName() string { return "dictionaries" }

// Entry is one option of a dictionary.
type Entry struct {
	ID           int64     `json:"id"`
	DictionaryID int64     `json:"dictionaryId"`
	Label        string    `json:"label"`
	Value        string    `json:"value"`
	Sort         int       `json:"sort"`
	Status       Status    `json:"status"`
	Tag          string    `json:"tag"`
	Remark       string    `json:"remark"`
	CreatedBy    *int64    `json:"-"`
	UpdatedBy    *int64    `json:"-"`
	CreatedAt    time.Time `json:"createdAt"`
	UpdatedAt    time.Time `json:"updatedAt"`
}

// TableName implements gorm's tabler.
func (Entry) TableName() string { return "dictionary_entries" }

// DictionaryInput is the editable part of a dictionary.
type DictionaryInput struct {
	Code   string `json:"code" binding:"required,max=64"`
	Name   string `json:"name" binding:"required,max=64"`
	Status Status `json:"status" binding:"required,oneof=active disabled"`
	Remark string `json:"remark" binding:"max=500"`
}

// EntryInput is the editable part of an entry.
type EntryInput struct {
	Label  string `json:"label" binding:"required,max=128"`
	Value  string `json:"value" binding:"required,max=128"`
	Sort   int    `json:"sort"`
	Status Status `json:"status" binding:"required,oneof=active disabled"`
	Tag    string `json:"tag" binding:"max=32"`
	Remark string `json:"remark" binding:"max=500"`
}

// DictionaryFilter selects dictionaries for a list.
type DictionaryFilter struct {
	page.Query

	Keyword string `form:"keyword"`
	Status  Status `form:"status"`
}

// Option is an entry as a picker shows it.
type Option struct {
	Label string `json:"label"`
	Value string `json:"value"`
	Tag   string `json:"tag"`
}

// Dictionaries manages dictionaries and their entries.
type Dictionaries struct {
	db *gorm.DB
}

// NewDictionaries returns the dictionary service.
func NewDictionaries(db *gorm.DB) *Dictionaries {
	return &Dictionaries{db: db}
}

// List returns one page of dictionaries.
func (s *Dictionaries) List(ctx context.Context, f DictionaryFilter) (page.Result[Dictionary], error) {
	q := s.db.WithContext(ctx).Model(&Dictionary{})
	if f.Keyword != "" {
		like := database.Like(f.Keyword)
		q = q.Where("code ILIKE ? OR name ILIKE ?", like, like)
	}
	if f.Status != "" {
		q = q.Where("status = ?", f.Status)
	}
	res, err := database.Paginate[Dictionary](q.Order("id"), f.Query)
	if err != nil {
		return page.Result[Dictionary]{}, fmt.Errorf("system: list dictionaries: %w", err)
	}
	return res, nil
}

// Create adds a dictionary.
func (s *Dictionaries) Create(ctx context.Context, actor int64, in DictionaryInput) (Dictionary, error) {
	d := Dictionary{Code: in.Code, Name: in.Name, Status: in.Status, Remark: in.Remark, CreatedBy: &actor, UpdatedBy: &actor}
	if err := s.db.WithContext(ctx).Create(&d).Error; err != nil {
		return Dictionary{}, writeError(err, ErrDictionaryCode)
	}
	return d, nil
}

// Update edits a dictionary.
func (s *Dictionaries) Update(ctx context.Context, actor, id int64, in DictionaryInput) error {
	res := s.db.WithContext(ctx).Model(&Dictionary{}).Where("id = ?", id).Updates(map[string]any{
		"code": in.Code, "name": in.Name, "status": in.Status, "remark": in.Remark,
		"updated_by": actor, "updated_at": time.Now(),
	})
	if res.Error != nil {
		return writeError(res.Error, ErrDictionaryCode)
	}
	return database.Affected(res, ErrDictionaryNotFound)
}

// Delete removes dictionaries with their entries.
func (s *Dictionaries) Delete(ctx context.Context, ids []int64) error {
	if err := s.db.WithContext(ctx).Where("id IN ?", ids).Delete(&Dictionary{}).Error; err != nil {
		return fmt.Errorf("system: delete dictionaries: %w", err)
	}
	return nil
}

// Get returns one dictionary by ID.
func (s *Dictionaries) Get(ctx context.Context, id int64) (Dictionary, error) {
	var row Dictionary
	err := s.db.WithContext(ctx).Take(&row, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Dictionary{}, ErrDictionaryNotFound
	}
	if err != nil {
		return Dictionary{}, fmt.Errorf("system: get dictionary %d: %w", id, err)
	}
	return row, nil
}

// Entries returns every entry of a dictionary ordered by sort.
func (s *Dictionaries) Entries(ctx context.Context, dictionaryID int64) ([]Entry, error) {
	var out []Entry
	if err := s.db.WithContext(ctx).Where("dictionary_id = ?", dictionaryID).Order("sort, id").Find(&out).Error; err != nil {
		return nil, fmt.Errorf("system: list entries: %w", err)
	}
	if out == nil {
		out = []Entry{}
	}
	return out, nil
}

// CreateEntry adds an entry to a dictionary.
func (s *Dictionaries) CreateEntry(ctx context.Context, actor, dictionaryID int64, in EntryInput) (Entry, error) {
	e := Entry{
		DictionaryID: dictionaryID, Label: in.Label, Value: in.Value, Sort: in.Sort,
		Status: in.Status, Tag: in.Tag, Remark: in.Remark, CreatedBy: &actor, UpdatedBy: &actor,
	}
	if err := s.db.WithContext(ctx).Create(&e).Error; err != nil {
		if database.IsForeignKey(err) {
			return Entry{}, ErrDictionaryNotFound
		}
		return Entry{}, writeError(err, ErrEntryValue)
	}
	return e, nil
}

// UpdateEntry edits an entry.
func (s *Dictionaries) UpdateEntry(ctx context.Context, actor, id int64, in EntryInput) error {
	res := s.db.WithContext(ctx).Model(&Entry{}).Where("id = ?", id).Updates(map[string]any{
		"label": in.Label, "value": in.Value, "sort": in.Sort, "status": in.Status,
		"tag": in.Tag, "remark": in.Remark, "updated_by": actor, "updated_at": time.Now(),
	})
	if res.Error != nil {
		return writeError(res.Error, ErrEntryValue)
	}
	return database.Affected(res, ErrEntryNotFound)
}

// DeleteEntries removes entries.
func (s *Dictionaries) DeleteEntries(ctx context.Context, ids []int64) error {
	if err := s.db.WithContext(ctx).Where("id IN ?", ids).Delete(&Entry{}).Error; err != nil {
		return fmt.Errorf("system: delete entries: %w", err)
	}
	return nil
}

// Options returns the active entries of the active dictionary code.
func (s *Dictionaries) Options(ctx context.Context, code string) ([]Option, error) {
	var out []Option
	err := s.db.WithContext(ctx).Model(&Entry{}).
		Select("dictionary_entries.label, dictionary_entries.value, dictionary_entries.tag").
		Joins("JOIN dictionaries d ON d.id = dictionary_entries.dictionary_id").
		Where("d.code = ? AND d.status = ? AND dictionary_entries.status = ?", code, StatusActive, StatusActive).
		Order("dictionary_entries.sort, dictionary_entries.id").
		Scan(&out).Error
	if err != nil {
		return nil, fmt.Errorf("system: dictionary options: %w", err)
	}
	if out == nil {
		out = []Option{}
	}
	return out, nil
}

func writeError(err, duplicate error) error {
	if database.IsDuplicate(err) {
		return duplicate
	}
	return fmt.Errorf("system: write: %w", err)
}

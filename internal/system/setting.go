package system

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

// ErrSettingNotFound reports an unknown setting key.
var ErrSettingNotFound = apperr.New(apperr.KindNotFound, "system.setting_not_found", "参数不存在")

// Setting is an operator-tunable value. Keys are declared in code by
// DefaultSettings; operators change only values.
type Setting struct {
	Key       string    `json:"key" gorm:"primaryKey"`
	Value     string    `json:"value"`
	Name      string    `json:"name"`
	Public    bool      `json:"public"`
	Remark    string    `json:"remark"`
	UpdatedBy *int64    `json:"-"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// TableName implements gorm's tabler.
func (Setting) TableName() string { return "settings" }

// DefaultSettings lists every setting with its initial value.
func DefaultSettings() []Setting {
	return []Setting{
		{Key: "site.name", Value: "motor", Name: "站点名称", Public: true},
		{Key: "site.logo", Value: "", Name: "站点图标 URL", Public: true},
		{Key: "audit.retention_days", Value: "180", Name: "审计日志保留天数"},
	}
}

// Settings manages operator-tunable values.
type Settings struct {
	db *gorm.DB
}

// NewSettings returns the settings service.
func NewSettings(db *gorm.DB) *Settings {
	return &Settings{db: db}
}

// List returns every setting ordered by key.
func (s *Settings) List(ctx context.Context) ([]Setting, error) {
	var out []Setting
	if err := s.db.WithContext(ctx).Order("key").Find(&out).Error; err != nil {
		return nil, fmt.Errorf("system: list settings: %w", err)
	}
	return out, nil
}

// Public returns the settings readable before sign-in as a key-value map.
func (s *Settings) Public(ctx context.Context) (map[string]string, error) {
	var rows []Setting
	if err := s.db.WithContext(ctx).Where("public").Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("system: public settings: %w", err)
	}
	out := make(map[string]string, len(rows))
	for _, r := range rows {
		out[r.Key] = r.Value
	}
	return out, nil
}

// Value returns one setting's value.
func (s *Settings) Value(ctx context.Context, key string) (string, error) {
	var v Setting
	err := s.db.WithContext(ctx).Select("value").Take(&v, "key = ?", key).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return "", ErrSettingNotFound
	}
	if err != nil {
		return "", fmt.Errorf("system: setting %s: %w", key, err)
	}
	return v.Value, nil
}

// Set changes one setting's value.
func (s *Settings) Set(ctx context.Context, actor int64, key, value string) error {
	res := s.db.WithContext(ctx).Model(&Setting{}).Where("key = ?", key).
		Updates(map[string]any{"value": value, "updated_by": actor, "updated_at": time.Now()})
	return database.Affected(res, ErrSettingNotFound)
}

// SeedSettings inserts settings that do not exist yet and refreshes names
// of those that do; values chosen by operators are kept.
func SeedSettings(ctx context.Context, db *gorm.DB) error {
	err := db.WithContext(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "key"}},
		DoUpdates: clause.AssignmentColumns([]string{"name", "public"}),
	}).Create(DefaultSettings()).Error
	if err != nil {
		return fmt.Errorf("system: seed settings: %w", err)
	}
	return nil
}

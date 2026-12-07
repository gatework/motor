package system

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/database"
)

// NavigationManifestVersion identifies the registered page IDs understood by this release.
const NavigationManifestVersion = "motor-ui.phase1.2026-12"

var (
	errNavigationConflict = apperr.New(apperr.KindConflict, "system.navigation_conflict", "导航已被其他管理员更新，请重新载入后再编辑")
	errNavigationManifest = apperr.New(apperr.KindConflict, "system.navigation_manifest_changed", "页面目录版本已变更，请刷新控制台")
	errNavigationInvalid  = apperr.New(apperr.KindInvalid, "system.navigation_invalid", "导航结构无效")
	navigationKey         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$`)
)

// NavigationNode contains presentation metadata. A page refers to a trusted
// route ID; paths, components and authorization rules are owned by the client release.
type NavigationNode struct {
	Key       string  `json:"key"`
	ParentKey *string `json:"parentKey"`
	Kind      string  `json:"kind"`
	RouteID   string  `json:"routeId,omitempty"`
	Title     string  `json:"title"`
	Icon      string  `json:"icon,omitempty"`
	Sort      int     `json:"sort"`
	Hidden    bool    `json:"hidden"`
}

// UnmarshalJSON rejects fields outside the navigation presentation contract.
func (n *NavigationNode) UnmarshalJSON(data []byte) error {
	type wire NavigationNode
	var node wire
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&node); err != nil {
		return fmt.Errorf("system: decode navigation node: %w", err)
	}
	*n = NavigationNode(node)
	return nil
}

// NavigationConfig is the single published menu revision.
type NavigationConfig struct {
	ID                   int              `json:"-" gorm:"primaryKey"`
	Version              int64            `json:"version"`
	SavedManifestVersion string           `json:"savedManifestVersion"`
	Items                []NavigationNode `json:"items" gorm:"serializer:json;type:jsonb"`
	UpdatedAt            time.Time        `json:"updatedAt"`
	UpdatedBy            *int64           `json:"updatedBy"`
}

// TableName implements the GORM table mapping.
func (NavigationConfig) TableName() string { return "system_navigation" }

// NavigationRevision identifies the exact document and release reviewed by an editor.
type NavigationRevision struct {
	Version               int64  `json:"version" binding:"required,gt=0"`
	ClientManifestVersion string `json:"clientManifestVersion" binding:"required,max=100"`
}

// Navigation manages versioned menu presentation for the console.
type Navigation struct{ db *gorm.DB }

// NewNavigation constructs the store used by the navigation endpoints.
func NewNavigation(db *gorm.DB) *Navigation { return &Navigation{db: db} }

// Config loads the published document. The initial row uses release defaults.
func (s *Navigation) Config(ctx context.Context) (NavigationConfig, error) {
	var row NavigationConfig
	if err := s.db.WithContext(ctx).First(&row, 1).Error; err != nil {
		return row, fmt.Errorf("system: read navigation: %w", err)
	}
	if row.Items == nil {
		row.Items = defaultNavigation()
		row.SavedManifestVersion = NavigationManifestVersion
	}
	return row, nil
}

// Publish replaces the complete document only if the editor's revision is current.
func (s *Navigation) Publish(ctx context.Context, actor int64, revision NavigationRevision, items []NavigationNode) (NavigationConfig, error) {
	var row NavigationConfig
	if revision.ClientManifestVersion != NavigationManifestVersion {
		return row, errNavigationManifest
	}
	if err := validateNavigation(items); err != nil {
		return row, err
	}
	data, err := json.Marshal(items)
	if err != nil {
		return row, fmt.Errorf("system: encode navigation: %w", err)
	}
	result := s.db.WithContext(ctx).Model(&row).Clauses(clause.Returning{}).
		Where("id = ? AND version = ?", 1, revision.Version).
		Updates(map[string]any{"items": string(data), "version": gorm.Expr("version + 1"), "saved_manifest_version": NavigationManifestVersion, "updated_at": time.Now(), "updated_by": actor})
	return row, database.Affected(result, errNavigationConflict)
}

func validateNavigation(items []NavigationNode) error {
	if items == nil || len(items) > 200 {
		return errNavigationInvalid.WithMessage("请提交完整的节点数组，最多允许 200 项")
	}
	byKey := make(map[string]NavigationNode, len(items))
	routes := make(map[string]bool, len(items))
	registered := make(map[string]bool)
	for _, node := range defaultNavigation() {
		if node.Kind == "page" {
			registered[node.RouteID] = true
		}
	}
	for _, node := range items {
		if _, exists := byKey[node.Key]; exists || !navigationKey.MatchString(node.Key) {
			return errNavigationInvalid.WithMessage("导航标识为空、重复或格式无效")
		}
		if strings.TrimSpace(node.Title) == "" || utf8.RuneCountInString(node.Title) > 40 || node.Sort < 0 || node.Sort > 9999 ||
			!slices.Contains([]string{"", "setting", "user", "team", "apartment", "safety", "appstore", "audit", "file", "login", "folder"}, node.Icon) {
			return errNavigationInvalid.WithMessage("请检查名称、图标和排序")
		}
		switch node.Kind {
		case "page":
			if !registered[node.RouteID] || routes[node.RouteID] {
				return errNavigationInvalid.WithMessage("页面未注册或已存在于导航")
			}
			routes[node.RouteID] = true
		case "group":
			if node.RouteID != "" {
				return errNavigationInvalid.WithMessage("分组不能关联页面")
			}
		default:
			return errNavigationInvalid.WithMessage("节点类型无效")
		}
		byKey[node.Key] = node
	}
	for _, node := range items {
		for depth := 1; node.ParentKey != nil; depth++ {
			if depth >= 3 {
				return errNavigationInvalid.WithMessage("导航不能形成循环，最多支持三级")
			}
			node = byKey[*node.ParentKey]
			if node.Kind != "group" {
				return errNavigationInvalid.WithMessage("父节点必须是已有分组")
			}
		}
	}
	return nil
}

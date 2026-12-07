package firemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/firemon/traffic"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/database"
)

var errRiskInput = apperr.New(apperr.KindInvalid, "firemon.risk_input", "请核对端口、检查条件或例外范围")
var errRiskBasis = apperr.New(apperr.KindConflict, "firemon.risk_basis_changed", "当前证据或检查规则已更新，请重新运行风险检查")

// RiskPort names a protocol-specific destination port interval.
type RiskPort struct {
	ID       string `json:"id" binding:"required,max=80"`
	Name     string `json:"name" binding:"required,max=100"`
	Protocol string `json:"protocol" binding:"required,oneof=tcp udp"`
	Ports    string `json:"ports" binding:"required,max=11"`
	Purpose  string `json:"purpose" binding:"max=500"`
}

// RiskControl selects rule declarations for a snapshot review.
type RiskControl struct {
	ID                string   `json:"id" binding:"required,max=80"`
	Name              string   `json:"name" binding:"required,max=120"`
	Kind              string   `json:"kind" binding:"oneof=ports unresolved"`
	Severity          string   `json:"severity" binding:"oneof=medium high critical"`
	Action            string   `json:"action" binding:"oneof=permit deny any"`
	FromZones         []string `json:"fromZones" binding:"required,min=1,max=128,dive,required,max=128"`
	ToZones           []string `json:"toZones" binding:"required,min=1,max=128,dive,required,max=128"`
	Source            string   `json:"source" binding:"required,max=8192"`
	Destination       string   `json:"destination" binding:"required,max=8192"`
	PortIDs           []string `json:"portIds" binding:"max=128,dive,required,max=80"`
	IncludeAnyService bool     `json:"includeAnyService"`
	Enabled           bool     `json:"enabled"`
	Rationale         string   `json:"rationale" binding:"max=1200"`
	Version           int64    `json:"version"`
}

// RiskSettings is the versioned risk policy of one firewall instance.
type RiskSettings struct {
	Version  int64         `json:"version" binding:"required,gt=0"`
	Ports    []RiskPort    `json:"ports" binding:"required,max=128,dive"`
	Controls []RiskControl `json:"controls" binding:"required,max=64,dive"`
}

func defaultRiskSettings() RiskSettings {
	ports := []RiskPort{
		{"ssh", "SSH", "tcp", "22", "远程管理"}, {"rdp", "RDP", "tcp", "3389", "远程桌面"},
		{"vnc", "VNC", "tcp", "5900-5905", "图形控制"}, {"mysql", "MySQL", "tcp", "3306", "数据库"},
		{"postgres", "PostgreSQL", "tcp", "5432", "数据库"}, {"mssql", "SQL Server", "tcp", "1433", "数据库"},
		{"redis", "Redis", "tcp", "6379", "数据服务"}, {"snmp", "SNMP", "udp", "161", "设备监控"},
	}
	base := RiskControl{Version: 1, Enabled: true, Action: "permit", Severity: "high", Kind: "ports",
		FromZones: []string{"*"}, ToZones: []string{"*"}, Source: "any", Destination: "any", IncludeAnyService: true}
	remote, db, monitor, incomplete := base, base, base, base
	remote.ID, remote.Name, remote.PortIDs = "remote", "远程管理端口暴露", []string{"ssh", "rdp", "vnc"}
	db.ID, db.Name, db.PortIDs = "database", "数据库服务暴露", []string{"mysql", "postgres", "mssql", "redis"}
	monitor.ID, monitor.Name, monitor.Severity, monitor.PortIDs = "monitor", "监控管理端口暴露", "medium", []string{"snmp"}
	incomplete.ID, incomplete.Name, incomplete.Kind, incomplete.Severity = "unresolved", "策略解析完整性", "unresolved", "medium"
	remote.Rationale = "核对远程管理的来源、跳板机和维护窗口。"
	db.Rationale = "核对数据库访问的来源应用与授权服务范围。"
	monitor.Rationale = "核对监控系统的来源和已授权设备范围。"
	incomplete.Rationale = "核对动态地址、服务和应用解析的完整性。"
	return RiskSettings{Version: 1, Ports: ports, Controls: []RiskControl{remote, db, monitor, incomplete}}
}

func riskSettings(db *gorm.DB, instanceID int64) (RiskSettings, error) {
	var saved struct{ Definition json.RawMessage }
	err := db.Table("firemon_risk_settings").Select("definition").Take(&saved, "instance_id = ?", instanceID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return defaultRiskSettings(), nil
	}
	if err != nil {
		return RiskSettings{}, fmt.Errorf("firemon: read risk settings: %w", err)
	}
	var settings RiskSettings
	if err := json.Unmarshal(saved.Definition, &settings); err != nil {
		return RiskSettings{}, fmt.Errorf("firemon: decode risk settings: %w", err)
	}
	return settings, nil
}

// SaveRiskSettings publishes a new revision. Referenced port edits invalidate prior approvals.
func (s *Service) SaveRiskSettings(ctx context.Context, actor, snapshotID int64, in RiskSettings) (RiskSettings, error) {
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		snap, err := writableRiskSnapshot(tx, snapshotID)
		if err != nil {
			return err
		}
		prev, err := riskSettings(tx, snap.InstanceID)
		if err != nil {
			return err
		}
		if in.Version != prev.Version {
			return ErrConflict
		}
		if err := in.revise(prev); err != nil {
			return err
		}
		row := map[string]any{"instance_id": snap.InstanceID, "version": in.Version, "definition": mustJSON(in), "updated_at": s.now(), "updated_by": actor}
		op := tx.Table("firemon_risk_settings").Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "instance_id"}},
			DoUpdates: clause.AssignmentColumns([]string{"definition", "version", "updated_at", "updated_by"})}).Create(row)
		return database.Affected(op, ErrConflict)
	})
	return in, err
}

func writableRiskSnapshot(db *gorm.DB, id int64) (Snapshot, error) {
	var snap Snapshot
	if err := db.Select("id", "instance_id", "complete", "parser_version", "semantic_digest").Take(&snap, id).Error; err != nil {
		return Snapshot{}, notFound(err, ErrSnapshotNotFound, "risk snapshot")
	}
	var inst Instance
	err := db.Clauses(clause.Locking{Strength: "UPDATE"}).Select("id", "archived_at", "current_snapshot_id").Take(&inst, snap.InstanceID).Error
	if err != nil {
		return Snapshot{}, notFound(err, ErrInstanceNotFound, "lock risk policy")
	}
	if inst.ArchivedAt != nil {
		return Snapshot{}, ErrArchived
	}
	if inst.CurrentSnapshotID == nil || *inst.CurrentSnapshotID != id || !snap.Complete || !snap.usesCurrentParser() {
		return Snapshot{}, errRiskBasis
	}
	return snap, nil
}

func riskPortServices(ports []RiskPort) (map[string]traffic.ServiceSet, error) {
	out := make(map[string]traffic.ServiceSet, len(ports))
	for _, p := range ports {
		if _, exists := out[p.ID]; exists || strings.TrimSpace(p.ID) == "" || strings.TrimSpace(p.Name) == "" || !slices.Contains([]string{"tcp", "udp"}, p.Protocol) {
			return nil, errRiskInput
		}
		if p.Ports == "" || strings.ContainsFunc(p.Ports, func(c rune) bool { return c != '-' && (c < '0' || c > '9') }) {
			return nil, errRiskInput
		}
		r, err := traffic.ParsePortRange(p.Ports)
		if err != nil {
			return nil, errRiskInput
		}
		protocol := traffic.ProtocolTCP
		if p.Protocol == "udp" {
			protocol = traffic.ProtocolUDP
		}
		out[p.ID] = traffic.PortService(protocol, r)
	}
	return out, nil
}

func (c RiskControl) checkSpace(ports map[string]traffic.ServiceSet) (traffic.Space, error) {
	src, e := traffic.ParseAddressSet(c.Source)
	if e != nil || src.IsEmpty() {
		return traffic.Space{}, errRiskInput
	}
	dst, e := traffic.ParseAddressSet(c.Destination)
	if e != nil || dst.IsEmpty() {
		return traffic.Space{}, errRiskInput
	}
	if c.Kind == "unresolved" {
		if !src.Equal(traffic.AnyAddress()) || !dst.Equal(traffic.AnyAddress()) || len(c.PortIDs) > 0 {
			return traffic.Space{}, errRiskInput
		}
		return traffic.AnySpace(), nil
	}
	var services traffic.ServiceSet
	for _, id := range c.PortIDs {
		value, ok := ports[id]
		if !ok {
			return traffic.Space{}, errRiskInput
		}
		services = services.Union(value)
	}
	if services.IsEmpty() || c.Kind != "ports" {
		return traffic.Space{}, errRiskInput
	}
	return traffic.Space{Src: src, Dst: dst, Service: services}, nil
}

func (s *RiskSettings) revise(prev RiskSettings) error {
	ports, err := riskPortServices(s.Ports)
	if err != nil {
		return err
	}
	oldPorts, err := riskPortServices(prev.Ports)
	if err != nil {
		return err
	}
	old := map[string]RiskControl{}
	for _, c := range prev.Controls {
		old[c.ID] = c
	}
	seen := map[string]bool{}
	s.Version = prev.Version + 1
	for i := range s.Controls {
		c := &s.Controls[i]
		if seen[c.ID] || strings.TrimSpace(c.ID) == "" || strings.TrimSpace(c.Name) == "" || !validRiskZones(c.FromZones) || !validRiskZones(c.ToZones) ||
			!slices.Contains([]string{"medium", "high", "critical"}, c.Severity) || !slices.Contains([]string{"permit", "deny", "any"}, c.Action) {
			return errRiskInput
		}
		seen[c.ID] = true
		_, err := c.checkSpace(ports)
		if err != nil {
			return err
		}
		c.Version = s.Version
		if prior, ok := old[c.ID]; ok {
			priorVersion := prior.Version
			prior.Enabled, prior.Version = c.Enabled, c.Version
			if reflect.DeepEqual(prior, *c) && !slices.ContainsFunc(c.PortIDs, func(key string) bool { return !ports[key].Equal(oldPorts[key]) }) {
				c.Version = priorVersion
			}
		}
	}
	return nil
}

func validRiskZones(v []string) bool {
	if len(v) == 0 || (slices.Contains(v, "*") && len(v) > 1) {
		return false
	}
	for _, zone := range v {
		if strings.TrimSpace(zone) == "" {
			return false
		}
	}
	return true
}

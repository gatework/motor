package assurance

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	fabricdevice "github.com/gatework/fabric/device"
	"github.com/gatework/motor/internal/netops/circuit"
	"github.com/gatework/netops/v2/evidence"
)

var errBinding = errors.New("assurance: affected port binding missing, ambiguous or stale")

// Scope records only relevant evidence providers and the exact approved bindings.
type Scope struct {
	Ports    []string  `json:"ports"`
	Bindings []Binding `json:"bindings"`
	Policy   string    `json:"policy"`
}

func canonical(p string) string {
	name, _ := fabricdevice.CanonicalInterface(strings.TrimSpace(p))
	return name
}

// Freeze snapshots the required evidence. Active circuit bindings cannot be
// shadowed by a port binding, even while a new circuit is being onboarded.
func (s *Service) Freeze(db *gorm.DB, id, generation int64, ports []string) (Scope, error) {
	result := Scope{Ports: ports}
	var rows []Binding
	if err := db.Session(&gorm.Session{}).Where("device_id = ?", id).Order("id").Find(&rows).Error; err != nil {
		return Scope{}, fmt.Errorf("assurance: bindings: %w", err)
	}
	seen := map[string]Binding{}
	for _, b := range rows {
		name := canonical(b.Port)
		if !slices.Contains(ports, name) {
			continue
		}
		if _, dup := seen[name]; dup || b.Generation != generation || !b.ready() {
			return Scope{}, errBinding
		}
		b.UpdatedAt = b.UpdatedAt.UTC()
		seen[name] = b
		result.Bindings = append(result.Bindings, b)
	}
	ends, err := circuitEnds(db, id)
	if err != nil {
		return Scope{}, err
	}
	for _, e := range ends {
		name := canonical(e.Interface)
		if !slices.Contains(ports, name) || (e.ZabbixInItem == "" && e.ZabbixOutItem == "") {
			continue
		}
		if !covers(seen[name], e) {
			return Scope{}, errBinding
		}
	}
	result.Policy = s.policy(result.Bindings)
	return result, nil
}

func (b Binding) ready() bool {
	if b.State != "manual" && b.State != "automatic" {
		return false
	}
	if b.Endpoint != "" && b.NetdiscoPort == "" {
		return false
	}
	if b.HostID == "" {
		return len(b.Items) == 0 && b.NetdiscoPort != ""
	}
	return len(b.Items) > 0
}

func covers(b Binding, e circuit.Endpoint) bool {
	return b.HostID != "" && b.HostID == string(e.ZabbixHostID) && (e.ZabbixInItem == "" || b.Items["in"] == string(e.ZabbixInItem)) && (e.ZabbixOutItem == "" || b.Items["out"] == string(e.ZabbixOutItem))
}

func circuitEnds(db *gorm.DB, id int64) ([]circuit.Endpoint, error) {
	var rows []circuit.Circuit
	// Lock planned and suspended lines too. Status can change without a new
	// foreign-key check on the device. Only active ends need observations.
	query := db.Session(&gorm.Session{}).Select("status", "a_device_id", "a_interface", "a_zabbix_host_id", "a_zabbix_in_item", "a_zabbix_out_item",
		"z_device_id", "z_interface", "z_zabbix_host_id", "z_zabbix_in_item", "z_zabbix_out_item")
	if err := query.Where("a_device_id = ? OR z_device_id = ?", id, id).Order("id").Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("assurance: circuit bindings: %w", err)
	}
	var ends []circuit.Endpoint
	for _, row := range rows {
		if row.Status != circuit.StatusActive {
			continue
		}
		for _, e := range []circuit.Endpoint{row.A, row.Z} {
			if e.DeviceID != nil && *e.DeviceID == id {
				ends = append(ends, e)
			}
		}
	}
	return ends, nil
}

func (s *Service) policy(bindings []Binding) string {
	var cfg Config
	for _, b := range bindings {
		cfg.MaxAge, cfg.Timeout, cfg.Interval = s.cfg.MaxAge, s.cfg.Timeout, s.cfg.Interval
		if b.NetdiscoPort != "" {
			cfg.DiscoveryKey = s.cfg.DiscoveryKey
		}
		if b.HostID != "" {
			cfg.MonitoringKey = s.cfg.MonitoringKey
			cfg.Rules = s.cfg.Rules
		}
	}
	body, _ := json.Marshal(cfg)
	return "v1:" + string(evidence.DigestOf(body))
}

// Recheck locks existing rows against edits during the short intent transaction.
func (s *Service) Recheck(tx *gorm.DB, id, generation int64, expected Scope) error {
	current, err := s.Freeze(tx.Clauses(clause.Locking{Strength: "SHARE"}), id, generation, expected.Ports)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(current, expected) {
		return errBinding
	}
	return nil
}

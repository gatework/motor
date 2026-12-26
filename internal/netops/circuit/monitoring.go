package circuit

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	"github.com/gatework/go-zabbix"

	"github.com/gatework/motor/internal/platform/apperr"
)

// Metrics is the bounded read surface needed by circuits.
type Metrics interface {
	Hosts(ctx context.Context, keyword string) (zabbix.MonitoredHostList, error)
	Items(ctx context.Context, hostID zabbix.HostID, keyword string) (zabbix.MonitoredItemList, error)
	ResolveRateBindings(ctx context.Context, bindings []zabbix.RateBinding) ([]zabbix.RateBindingResult, error)
	TrafficBatch(ctx context.Context, queries []zabbix.TrafficQuery) ([]zabbix.TrafficResult, error)
}

var _ Metrics = zabbix.Metrics{}

// A configured binding needs a host plus at least one direction on the same
// endpoint. A host chosen in a partially completed form does not qualify.
const (
	idPattern          = "^[1-9][0-9]{0,31}$"
	monitoredPredicate = `((a_zabbix_host_id ~ '` + idPattern + `' AND
		(a_zabbix_in_item ~ '` + idPattern + `' OR a_zabbix_out_item ~ '` + idPattern + `')) OR
		(z_zabbix_host_id ~ '` + idPattern + `' AND
		(z_zabbix_in_item ~ '` + idPattern + `' OR z_zabbix_out_item ~ '` + idPattern + `'))) = ?`
)

var decimalID = regexp.MustCompile(idPattern)

func (s *Service) validateBindings(ctx context.Context, in Input, cur *Circuit) error {
	var bindings []zabbix.RateBinding
	seen := make(map[ItemID]bool, 4)
	for i, e := range []Endpoint{in.A, in.Z} {
		if e.ZabbixHostID != "" && !decimalID.MatchString(string(e.ZabbixHostID)) {
			return ErrBinding
		}
		unchanged := cur != nil && e.sameBinding([2]Endpoint{cur.A, cur.Z}[i])
		for _, id := range []ItemID{e.ZabbixInItem, e.ZabbixOutItem} {
			if id == "" {
				continue
			}
			if e.ZabbixHostID == "" || !decimalID.MatchString(string(id)) {
				return ErrBinding
			}
			if seen[id] {
				return ErrBinding.WithMessage("同一监控项不能重复绑定到多个方向或端点")
			}
			seen[id] = true
			if !unchanged {
				bindings = append(bindings, zabbix.RateBinding{HostID: zabbix.HostID(e.ZabbixHostID), ItemID: zabbix.ItemID(id)})
			}
		}
	}
	if len(bindings) == 0 {
		return nil
	}
	if s.metrics == nil {
		return ErrZabbixOff
	}
	resolved, err := s.metrics.ResolveRateBindings(ctx, bindings)
	if err != nil {
		return zabbixError(err)
	}
	if len(resolved) != len(bindings) {
		return ErrZabbixUnavailable
	}
	for i, row := range resolved {
		if row.Err != nil {
			return zabbixError(row.Err)
		}
		// A temporary collector failure does not change ownership. Traffic
		// rechecks monitoring eligibility before sampling each saved pair.
		if row.Host.ID != bindings[i].HostID || row.Item.ID != bindings[i].ItemID || !row.Item.IsRateFor(row.Host.ID) {
			return ErrBinding
		}
	}
	return nil
}

func (e Endpoint) sameBinding(other Endpoint) bool {
	sameDevice := e.DeviceID == other.DeviceID || (e.DeviceID != nil && other.DeviceID != nil && *e.DeviceID == *other.DeviceID)
	return sameDevice && e.Interface == other.Interface && e.ZabbixHostID == other.ZabbixHostID &&
		e.ZabbixInItem == other.ZabbixInItem && e.ZabbixOutItem == other.ZabbixOutItem
}

// HostChoice identifies a candidate Zabbix host for a circuit.
type HostChoice struct {
	ID   HostID `json:"id"`
	Name string `json:"name"`
	Host string `json:"host"`
}

// ItemChoice identifies an enabled rate item on a host.
type ItemChoice struct {
	ID     ItemID `json:"id"`
	HostID HostID `json:"hostId"`
	Name   string `json:"name"`
	Key    string `json:"key"`
	Units  string `json:"units"`
}

// Choices is a bounded set of binding options.
type Choices[T HostChoice | ItemChoice] struct {
	Items   []T  `json:"items"`
	HasMore bool `json:"hasMore"`
}

// ZabbixHosts searches visible hosts for binding.
func (s *Service) ZabbixHosts(ctx context.Context, keyword string) (Choices[HostChoice], error) {
	var out Choices[HostChoice]
	if s.metrics == nil {
		return out, ErrZabbixOff
	}
	res, err := s.metrics.Hosts(ctx, keyword)
	if err != nil {
		return out, zabbixError(err)
	}
	out.Items, out.HasMore = make([]HostChoice, len(res.Items)), res.HasMore
	for i, row := range res.Items {
		out.Items[i] = HostChoice{ID: HostID(row.ID), Name: row.Name, Host: row.Host}
	}
	return out, nil
}

// ZabbixItems lists a host's rate items for binding.
func (s *Service) ZabbixItems(ctx context.Context, hostID HostID, keyword string) (Choices[ItemChoice], error) {
	var out Choices[ItemChoice]
	if !decimalID.MatchString(string(hostID)) {
		return out, apperr.ErrInvalid.WithMessage("hostId 必须是最多 32 位的正整数，不能以零开头")
	}
	if s.metrics == nil {
		return out, ErrZabbixOff
	}
	res, err := s.metrics.Items(ctx, zabbix.HostID(hostID), keyword)
	if err != nil {
		return out, zabbixError(err)
	}
	out.Items, out.HasMore = make([]ItemChoice, len(res.Items)), res.HasMore
	for i, row := range res.Items {
		out.Items[i] = ItemChoice{ID: ItemID(row.ID), HostID: HostID(row.HostID), Name: row.Name, Key: row.Key, Units: string(row.Units)}
	}
	return out, nil
}

func zabbixError(err error) error {
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("circuit: zabbix: %w", err)
	case errors.Is(err, zabbix.MetricErrorInvalidQuery):
		return apperr.ErrInvalid
	case errors.Is(err, zabbix.MetricErrorUnavailable):
		return ErrBinding
	default:
		return fmt.Errorf("%w: %w", ErrZabbixUnavailable, err)
	}
}

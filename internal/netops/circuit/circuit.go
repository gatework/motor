package circuit

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"gorm.io/gorm"

	"github.com/gatework/go-zabbix"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/page"
)

// Errors returned by the circuit package.
var (
	ErrNotFound          = apperr.New(apperr.KindNotFound, "circuit.not_found", "专线不存在")
	ErrConflict          = apperr.New(apperr.KindConflict, "circuit.version_conflict", "专线已被修改，请刷新后重试")
	ErrNumberTaken       = apperr.New(apperr.KindConflict, "circuit.number_taken", "专线编号已存在")
	ErrDeviceNotFound    = apperr.New(apperr.KindInvalid, "circuit.device_not_found", "关联的设备不存在")
	ErrSameDevice        = apperr.New(apperr.KindInvalid, "circuit.same_device", "A 端与 Z 端不能是同一台设备")
	ErrTerminated        = apperr.New(apperr.KindConflict, "circuit.terminated", "已终止的专线不能恢复")
	ErrNotPlanned        = apperr.New(apperr.KindConflict, "circuit.not_planned", "只能删除规划中的专线")
	ErrBinding           = apperr.New(apperr.KindInvalid, "circuit.binding_invalid", "Zabbix 监控项不属于所选主机或不是速率监控项")
	ErrContractDates     = apperr.New(apperr.KindInvalid, "circuit.contract_dates_invalid", "到期日期不能早于开通日期")
	ErrPeriod            = apperr.New(apperr.KindInvalid, "circuit.period_invalid", "不支持的时间范围")
	ErrZabbixOff         = apperr.New(apperr.KindUnavailable, "circuit.zabbix_not_configured", "未配置 Zabbix")
	ErrZabbixUnavailable = apperr.New(apperr.KindUnavailable, "circuit.zabbix_unavailable", "Zabbix 暂不可用")
)

// Input is the editable part of a circuit.
type Input struct {
	CircuitNo     string   `json:"circuitNo" binding:"required,max=120"`
	Name          string   `json:"name" binding:"required,max=160"`
	Provider      string   `json:"provider" binding:"required,max=160"`
	Category      string   `json:"category" binding:"required,oneof=mpls internet_dedicated sdwan dark_fiber p2p other"`
	Purpose       string   `json:"purpose" binding:"required,oneof=production_primary backup office_internet site_interconnect cloud_access partner_access management other"`
	Status        Status   `json:"status" binding:"required,oneof=planned active suspended terminated"`
	BandwidthMbps *int     `json:"bandwidthMbps" binding:"omitempty,min=1,max=1000000"`
	Region        string   `json:"region" binding:"max=120"`
	Organization  string   `json:"organization" binding:"max=160"`
	ContractNo    string   `json:"contractNo" binding:"max=160"`
	InstalledOn   *Date    `json:"installedOn"`
	ExpiresOn     *Date    `json:"expiresOn"`
	Payer         string   `json:"payer" binding:"required,oneof=us vendor shared"`
	Fee           *string  `json:"fee" binding:"omitempty,numeric,max=13"`
	Currency      string   `json:"currency" binding:"required,len=3,uppercase"`
	BillingCycle  string   `json:"billingCycle" binding:"omitempty,oneof=monthly quarterly yearly one_time"`
	RouteNotes    string   `json:"routeNotes" binding:"max=10000"`
	Notes         string   `json:"notes" binding:"max=10000"`
	A             Endpoint `json:"aEndpoint"`
	Z             Endpoint `json:"zEndpoint"`
	Version       int64    `json:"version"`
}

// Filter selects circuits for a list or an export.
type Filter struct {
	page.Query

	Monitored *bool `form:"monitored"`

	Keyword      string `form:"keyword"`
	Status       Status `form:"status"`
	Category     string `form:"category"`
	Provider     string `form:"provider"`
	Region       string `form:"region"`
	Organization string `form:"organization"`
	DeviceID     int64  `form:"deviceId"`
}

// Options are the distinct values the list filters offer.
type Options struct {
	ZabbixConfigured bool     `json:"zabbixConfigured"`
	Providers        []string `json:"providers"`
	Regions          []string `json:"regions"`
	Organizations    []string `json:"organizations"`
}

// Metrics reads Zabbix monitoring data. *zabbix.MetricsService implements it.
type Metrics interface {
	Hosts(ctx context.Context, keyword string) (zabbix.MonitoredHostList, error)
	Items(ctx context.Context, hostID, keyword string) (zabbix.MonitoredItemList, error)
	Item(ctx context.Context, id string) (zabbix.MonitoredItem, error)
	Traffic(ctx context.Context, q zabbix.TrafficQuery) (zabbix.TrafficSeries, error)
}

// Service manages circuits.
type Service struct {
	db      *gorm.DB
	metrics Metrics // nil when Zabbix is not configured
	now     func() time.Time
}

// NewService returns the circuit service. metrics may be nil.
func NewService(db *gorm.DB, metrics Metrics) *Service {
	return &Service{db: db, metrics: metrics, now: time.Now}
}

// List returns one page of circuits ordered by number.
func (s *Service) List(ctx context.Context, f Filter) (page.Result[Circuit], error) {
	res, err := database.Paginate[Circuit](s.filtered(ctx, f).Order("circuit_no"), f.Query)
	if err != nil {
		return page.Result[Circuit]{}, fmt.Errorf("circuit: list: %w", err)
	}
	return res, nil
}

// All returns every circuit matching f, for export.
func (s *Service) All(ctx context.Context, f Filter) ([]Circuit, error) {
	var out []Circuit
	if err := s.filtered(ctx, f).Order("circuit_no").Find(&out).Error; err != nil {
		return nil, fmt.Errorf("circuit: export: %w", err)
	}
	return out, nil
}

// Get returns one circuit.
func (s *Service) Get(ctx context.Context, id int64) (Circuit, error) {
	var c Circuit
	err := s.db.WithContext(ctx).Take(&c, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Circuit{}, ErrNotFound
	}
	if err != nil {
		return Circuit{}, fmt.Errorf("circuit: get %d: %w", id, err)
	}
	return c, nil
}

// Create adds a circuit.
func (s *Service) Create(ctx context.Context, actor int64, in Input) (Circuit, error) {
	normalize(&in)
	if err := s.validate(ctx, in, nil); err != nil {
		return Circuit{}, err
	}
	c := fromInput(in)
	c.Version, c.CreatedBy, c.UpdatedBy = 1, &actor, &actor
	if err := s.db.WithContext(ctx).Create(&c).Error; err != nil {
		return Circuit{}, writeError(err)
	}
	return c, nil
}

// Update edits a circuit, checking its version. A terminated circuit stays
// terminated.
func (s *Service) Update(ctx context.Context, actor, id int64, in Input) (Circuit, error) {
	normalize(&in)
	cur, err := s.Get(ctx, id)
	if err != nil {
		return Circuit{}, err
	}
	if cur.Version != in.Version {
		return Circuit{}, ErrConflict
	}
	if cur.Status == StatusTerminated && in.Status != StatusTerminated {
		return Circuit{}, ErrTerminated
	}
	if err := s.validate(ctx, in, &cur); err != nil {
		return Circuit{}, err
	}
	// Select("*") writes every column, including cleared ones; the version
	// predicate makes the whole replacement conditional on what was read.
	c := fromInput(in)
	c.Version, c.UpdatedBy, c.UpdatedAt = in.Version+1, &actor, s.now()
	res := s.db.WithContext(ctx).Model(&Circuit{}).
		Select("*").Omit("id", "created_by", "created_at").
		Where("id = ? AND version = ?", id, in.Version).
		Updates(&c)
	if res.Error != nil {
		return Circuit{}, writeError(res.Error)
	}
	if res.RowsAffected == 0 {
		return Circuit{}, ErrConflict
	}
	return s.Get(ctx, id)
}

// Delete removes a planned circuit at the given version.
func (s *Service) Delete(ctx context.Context, id, version int64) error {
	cur, err := s.Get(ctx, id)
	if err != nil {
		return err
	}
	if cur.Status != StatusPlanned {
		return ErrNotPlanned
	}
	res := s.db.WithContext(ctx).Where("id = ? AND version = ? AND status = ?", id, version, StatusPlanned).Delete(&Circuit{})
	return database.Affected(res, ErrConflict)
}

// Options returns the distinct providers, regions and organisations.
func (s *Service) Options(ctx context.Context) (Options, error) {
	out := Options{ZabbixConfigured: s.metrics != nil}
	for _, c := range []struct {
		column string
		dst    *[]string
	}{{"provider", &out.Providers}, {"region", &out.Regions}, {"organization", &out.Organizations}} {
		err := s.db.WithContext(ctx).Model(&Circuit{}).Where(c.column+" <> ''").
			Distinct().Order(c.column).Pluck(c.column, c.dst).Error
		if err != nil {
			return Options{}, fmt.Errorf("circuit: options %s: %w", c.column, err)
		}
		if *c.dst == nil {
			*c.dst = []string{}
		}
	}
	return out, nil
}

func (s *Service) filtered(ctx context.Context, f Filter) *gorm.DB {
	q := s.db.WithContext(ctx).Model(&Circuit{})
	if f.Keyword != "" {
		like := database.Like(f.Keyword)
		q = q.Where("circuit_no ILIKE ? OR name ILIKE ? OR contract_no ILIKE ? OR a_name ILIKE ? OR z_name ILIKE ?",
			like, like, like, like, like)
	}
	for _, c := range []struct{ col, v string }{
		{"status", string(f.Status)}, {"category", f.Category}, {"provider", f.Provider},
		{"region", f.Region}, {"organization", f.Organization},
	} {
		if c.v != "" {
			q = q.Where(c.col+" = ?", c.v)
		}
	}
	if f.Monitored != nil {
		q = q.Where("(a_zabbix_host_id <> '' OR z_zabbix_host_id <> '') = ?", *f.Monitored)
	}
	if f.DeviceID > 0 {
		q = q.Where("a_device_id = ? OR z_device_id = ?", f.DeviceID, f.DeviceID)
	}
	return q
}

// validate checks rules the binding tags cannot express. Zabbix bindings
// are verified only when they change, so an outage does not block editing
// unrelated fields.
func (s *Service) validate(ctx context.Context, in Input, cur *Circuit) error {
	if in.InstalledOn != nil && in.ExpiresOn != nil && in.ExpiresOn.Before(in.InstalledOn.Time) {
		return ErrContractDates
	}
	if in.A.DeviceID != nil && in.Z.DeviceID != nil && *in.A.DeviceID == *in.Z.DeviceID {
		return ErrSameDevice
	}
	for i, e := range []Endpoint{in.A, in.Z} {
		var prev *Endpoint
		if cur != nil {
			prev = &[]Endpoint{cur.A, cur.Z}[i]
		}
		if err := s.checkBinding(ctx, e, prev); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) checkBinding(ctx context.Context, e Endpoint, prev *Endpoint) error {
	items := e.items()
	if len(items) == 0 {
		return nil
	}
	if e.ZabbixHostID == "" {
		return ErrBinding.WithMessage("绑定监控项时必须选择 Zabbix 主机")
	}
	if prev != nil && prev.ZabbixHostID == e.ZabbixHostID &&
		prev.ZabbixInItem == e.ZabbixInItem && prev.ZabbixOutItem == e.ZabbixOutItem {
		return nil
	}
	if s.metrics == nil {
		return ErrZabbixOff
	}
	for _, id := range items {
		item, err := s.metrics.Item(ctx, id)
		if err != nil {
			return zabbixError(err)
		}
		if !item.IsRateFor(e.ZabbixHostID) {
			return ErrBinding
		}
	}
	return nil
}

func normalize(in *Input) {
	in.CircuitNo = strings.ToUpper(strings.TrimSpace(in.CircuitNo))
	in.Name = strings.TrimSpace(in.Name)
	in.Provider = strings.TrimSpace(in.Provider)
	for _, e := range []*Endpoint{&in.A, &in.Z} {
		if e.IP != nil && strings.TrimSpace(*e.IP) == "" {
			e.IP = nil
		}
	}
}

func fromInput(in Input) Circuit {
	return Circuit{
		CircuitNo: in.CircuitNo, Name: in.Name, Provider: in.Provider, Category: in.Category,
		Purpose: in.Purpose, Status: in.Status, BandwidthMbps: in.BandwidthMbps, Region: in.Region,
		Organization: in.Organization, ContractNo: in.ContractNo, InstalledOn: in.InstalledOn,
		ExpiresOn: in.ExpiresOn, Payer: in.Payer, Fee: in.Fee, Currency: in.Currency,
		BillingCycle: in.BillingCycle, RouteNotes: in.RouteNotes, Notes: in.Notes, A: in.A, Z: in.Z,
	}
}

func writeError(err error) error {
	switch {
	case database.IsDuplicate(err):
		return ErrNumberTaken
	case database.IsForeignKey(err):
		return ErrDeviceNotFound
	}
	return fmt.Errorf("circuit: write: %w", err)
}

func zabbixError(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("circuit: zabbix: %w", err)
	}
	if errors.Is(err, zabbix.MetricErrorUnavailable) {
		return ErrBinding
	}
	return fmt.Errorf("%w: %w", ErrZabbixUnavailable, err)
}

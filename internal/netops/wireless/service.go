package wireless

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/hibiken/asynq"
	"gorm.io/gorm"

	"github.com/gatework/wireless/vendors/h3c"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/page"
)

// ControllerType is the inventory type of a wireless controller.
const ControllerType = "wireless_controller"

// switchType is the inventory type offered as an AP's uplink.
const switchType = "switch"

// Dimensions motor stores, in collection order. LLDP is collected only on
// request, for selected APs.
const (
	DimAccessPoints = "access_points"
	DimRadios       = "radios"
	DimBSSes        = "bsses"
	DimClients      = "clients"
	DimLLDP         = "lldp"
)

var storedDimensions = []string{DimAccessPoints, DimRadios, DimBSSes, DimClients, DimLLDP}

// Config bounds wireless collection. Zero values take the defaults below.
type Config struct {
	// CollectTimeout bounds one collection, session and storage included.
	CollectTimeout time.Duration // default 15m
	// CommandTimeout and MaxOutputBytes widen the device session's limits:
	// client tables of large controllers are several megabytes.
	CommandTimeout time.Duration // default 3m
	MaxOutputBytes int64         // default 16 MiB
	// Interval schedules a collection of every active controller; zero
	// disables periodic collection.
	Interval time.Duration
	// StaleAfter is how old complete evidence may be and still count as
	// current in analysis.
	StaleAfter time.Duration // default 36h
	// APUsername and APPassword sign in to APs through the controller for
	// LLDP. They are read only when LLDP is requested.
	APUsername string
	APPassword string
}

func (c Config) withDefaults() Config {
	c.CollectTimeout = cmp.Or(c.CollectTimeout, 15*time.Minute)
	c.CommandTimeout = cmp.Or(c.CommandTimeout, 3*time.Minute)
	c.MaxOutputBytes = cmp.Or(c.MaxOutputBytes, 16<<20)
	c.StaleAfter = cmp.Or(c.StaleAfter, 36*time.Hour)
	return c
}

// Inventory reads devices. *device.Service implements it.
type Inventory interface {
	Get(ctx context.Context, id int64) (device.Device, error)
	List(ctx context.Context, f device.Filter) (page.Result[device.Device], error)
	All(ctx context.Context, f device.Filter) ([]device.Device, error)
	Lookup(ctx context.Context, ids []int64) (map[int64]device.Device, error)
}

// Connections tells how a device is reached. *access.Connections
// implements it.
type Connections interface {
	Effective(ctx context.Context, deviceID int64) (access.Connection, error)
}

// Enqueuer sends tasks. *asynq.Client implements it.
type Enqueuer interface {
	EnqueueContext(ctx context.Context, task *asynq.Task, opts ...asynq.Option) (*asynq.TaskInfo, error)
}

// Service serves wireless controllers, their resources and metadata.
type Service struct {
	db          *gorm.DB
	tasks       Enqueuer
	inventory   Inventory
	connections Connections
	cfg         Config
	now         func() time.Time
}

// NewService returns the wireless service; tasks is normally the
// *asynq.Client.
func NewService(db *gorm.DB, tasks Enqueuer, inventory Inventory, connections Connections, cfg Config) *Service {
	return &Service{
		db: db, tasks: tasks, inventory: inventory, connections: connections,
		cfg: cfg.withDefaults(), now: time.Now,
	}
}

// ControllerFilter selects controllers.
type ControllerFilter struct {
	page.Query

	Keyword   string        `form:"keyword"`
	Status    device.Status `form:"status"`
	GroupID   int64         `form:"groupId"`
	Ungrouped bool          `form:"ungrouped"`
}

// ControllerRow is a controller in the list with a summary of its evidence.
type ControllerRow struct {
	device.Device

	AccessPoints   int64         `json:"accessPoints"`
	OnlineAPs      int64         `json:"onlineAccessPoints"`
	Clients        int64         `json:"clients"`
	LastCollection *Collection   `json:"lastCollection"`
	APCoverage     *CoverageView `json:"apCoverage"`
	ClientCoverage *CoverageView `json:"clientCoverage"`
}

// CoverageView is a dimension's coverage with its freshness.
type CoverageView struct {
	Coverage

	Stale bool `json:"stale"`
}

// Counts are the stored resources of a controller.
type Counts struct {
	AccessPoints int64 `json:"accessPoints"`
	OnlineAPs    int64 `json:"onlineAccessPoints" gorm:"column:online_aps"`
	AbsentAPs    int64 `json:"absentAccessPoints" gorm:"column:absent_aps"`
	Radios       int64 `json:"radios"`
	BSSes        int64 `json:"bsses"`
	Clients      int64 `json:"clients"`
}

// ControllerDetail is one controller with what motor can collect from it
// and what it holds.
type ControllerDetail struct {
	Device              device.Device  `json:"device"`
	Platform            string         `json:"platform"`
	SupportedDimensions []string       `json:"supportedDimensions"`
	DefaultDimensions   []string       `json:"defaultDimensions"`
	Coverage            []CoverageView `json:"coverage"`
	Counts              Counts         `json:"counts"`
	APGroups            []string       `json:"apGroups"`
	LastCollection      *Collection    `json:"lastCollection"`
}

// GroupCount is how many controllers a device group holds; a nil group is
// the ungrouped controllers.
type GroupCount struct {
	GroupID     *int64 `json:"groupId"`
	Name        string `json:"name"`
	Controllers int    `json:"controllers"`
}

// SwitchFilter selects candidate uplink switches.
type SwitchFilter struct {
	page.Query

	Keyword string `form:"keyword"`
}

// Controllers returns one page of controllers with their summaries.
func (s *Service) Controllers(ctx context.Context, f ControllerFilter) (page.Result[ControllerRow], error) {
	res, err := s.inventory.List(ctx, device.Filter{
		Query: f.Query, Keyword: f.Keyword, Status: f.Status, GroupID: f.GroupID,
		Ungrouped: f.Ungrouped, Type: ControllerType,
	})
	if err != nil {
		return page.Result[ControllerRow]{}, fmt.Errorf("wireless: controllers: %w", err)
	}
	ids := make([]int64, 0, len(res.List))
	for _, d := range res.List {
		ids = append(ids, d.ID)
	}
	sums, err := s.summaries(ctx, ids)
	if err != nil {
		return page.Result[ControllerRow]{}, err
	}
	return page.Map(res, func(d device.Device) ControllerRow {
		row := sums[d.ID]
		row.Device = d
		return row
	}), nil
}

// Controller returns one controller's detail.
func (s *Service) Controller(ctx context.Context, id int64) (ControllerDetail, error) {
	d, err := s.controller(ctx, id)
	if err != nil {
		return ControllerDetail{}, err
	}
	out := ControllerDetail{Device: d, SupportedDimensions: []string{}, DefaultDimensions: []string{}, APGroups: []string{}}
	if c, err := s.connections.Effective(ctx, id); err == nil && c.Profile == h3c.Platform {
		out.Platform = "h3c"
		out.SupportedDimensions = slices.Clone(storedDimensions)
		out.DefaultDimensions = slices.DeleteFunc(slices.Clone(out.SupportedDimensions), func(d string) bool { return d == DimLLDP })
	}
	if out.Coverage, err = s.coverage(ctx, id); err != nil {
		return ControllerDetail{}, err
	}
	if out.Counts, err = s.counts(ctx, id); err != nil {
		return ControllerDetail{}, err
	}
	db := s.db.WithContext(ctx)
	if err := db.Model(&AccessPoint{}).Where("controller_id = ? AND group_name <> ''", id).
		Distinct().Order("group_name").Pluck("group_name", &out.APGroups).Error; err != nil {
		return ControllerDetail{}, fmt.Errorf("wireless: ap groups %d: %w", id, err)
	}
	var last []Collection
	if err := db.Where("controller_id = ?", id).Order("id DESC").Limit(1).Find(&last).Error; err != nil {
		return ControllerDetail{}, fmt.Errorf("wireless: last collection %d: %w", id, err)
	}
	if len(last) == 1 {
		out.LastCollection = &last[0]
	}
	return out, nil
}

// Groups counts controllers per device group, for the controller tree.
func (s *Service) Groups(ctx context.Context) ([]GroupCount, error) {
	all, err := s.inventory.All(ctx, device.Filter{Type: ControllerType})
	if err != nil {
		return nil, fmt.Errorf("wireless: groups: %w", err)
	}
	counts := map[int64]GroupCount{}
	ungrouped := 0
	for _, d := range all {
		if d.GroupID == nil {
			ungrouped++
			continue
		}
		g := counts[*d.GroupID]
		g.GroupID, g.Name = d.GroupID, d.GroupName
		g.Controllers++
		counts[*d.GroupID] = g
	}
	out := make([]GroupCount, 0, len(counts)+1)
	for _, group := range counts {
		out = append(out, group)
	}
	slices.SortFunc(out, func(a, b GroupCount) int { return cmp.Compare(*a.GroupID, *b.GroupID) })
	if ungrouped > 0 {
		out = append(out, GroupCount{Controllers: ungrouped})
	}
	return out, nil
}

// Switches returns one page of inventory switches an AP may be associated
// with.
func (s *Service) Switches(ctx context.Context, f SwitchFilter) (page.Result[device.Device], error) {
	res, err := s.inventory.List(ctx, device.Filter{Query: f.Query, Keyword: f.Keyword, Type: switchType})
	if err != nil {
		return page.Result[device.Device]{}, fmt.Errorf("wireless: switches: %w", err)
	}
	return res, nil
}

// controller loads a device and checks that it is a wireless controller.
func (s *Service) controller(ctx context.Context, id int64) (device.Device, error) {
	d, err := s.inventory.Get(ctx, id)
	if errors.Is(err, device.ErrNotFound) {
		return device.Device{}, ErrControllerNotFound
	}
	if err != nil {
		return device.Device{}, fmt.Errorf("wireless: controller %d: %w", id, err)
	}
	if d.Type != ControllerType {
		return device.Device{}, ErrControllerNotFound
	}
	return d, nil
}

func (s *Service) coverage(ctx context.Context, id int64) ([]CoverageView, error) {
	var rows []Coverage
	if err := s.db.WithContext(ctx).Where("controller_id = ?", id).Order("dimension").Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("wireless: coverage %d: %w", id, err)
	}
	cutoff := s.now().Add(-s.cfg.StaleAfter)
	out := make([]CoverageView, 0, len(rows))
	for _, c := range rows {
		out = append(out, coverageView(c, cutoff))
	}
	return out, nil
}

func coverageView(c Coverage, cutoff time.Time) CoverageView {
	return CoverageView{Coverage: c, Stale: c.CompleteAt == nil || c.CompleteAt.Before(cutoff)}
}

// clientCoverage loads one batch for the paged client search and action review.
func (s *Service) clientCoverage(ctx context.Context, ids []int64) (map[int64]CoverageView, error) {
	out := make(map[int64]CoverageView, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	var rows []Coverage
	if err := s.db.WithContext(ctx).Where("controller_id IN ? AND dimension = ?", ids, DimClients).Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("wireless: client coverage: %w", err)
	}
	cutoff := s.now().Add(-s.cfg.StaleAfter)
	for _, c := range rows {
		out[c.ControllerID] = coverageView(c, cutoff)
	}
	return out, nil
}

func (s *Service) counts(ctx context.Context, id int64) (Counts, error) {
	var c Counts
	db := s.db.WithContext(ctx)
	err := db.Model(&AccessPoint{}).Where("controller_id = ?", id).
		Select("count(*) FILTER (WHERE present) AS access_points, " +
			"count(*) FILTER (WHERE present AND status = 'online') AS online_aps, " +
			"count(*) FILTER (WHERE NOT present) AS absent_aps").
		Scan(&c).Error
	if err != nil {
		return Counts{}, fmt.Errorf("wireless: count aps %d: %w", id, err)
	}
	for _, t := range []struct {
		model any
		dst   *int64
	}{{&Radio{}, &c.Radios}, {&BSS{}, &c.BSSes}, {&Client{}, &c.Clients}} {
		if err := db.Model(t.model).Where("controller_id = ?", id).Count(t.dst).Error; err != nil {
			return Counts{}, fmt.Errorf("wireless: count resources %d: %w", id, err)
		}
	}
	return c, nil
}

// summaries loads the list summary of each controller in ids.
func (s *Service) summaries(ctx context.Context, ids []int64) (map[int64]ControllerRow, error) {
	out := make(map[int64]ControllerRow, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	db := s.db.WithContext(ctx)
	var aps []struct {
		ControllerID  int64
		Total, Online int64
	}
	err := db.Model(&AccessPoint{}).Where("controller_id IN ? AND present", ids).
		Select("controller_id, count(*) AS total, count(*) FILTER (WHERE status = 'online') AS online").
		Group("controller_id").Scan(&aps).Error
	if err != nil {
		return nil, fmt.Errorf("wireless: ap summaries: %w", err)
	}
	var clients []struct{ ControllerID, N int64 }
	if err := db.Model(&Client{}).Where("controller_id IN ?", ids).
		Select("controller_id, count(*) AS n").Group("controller_id").Scan(&clients).Error; err != nil {
		return nil, fmt.Errorf("wireless: client summaries: %w", err)
	}
	var last []Collection
	if err := db.Raw("SELECT DISTINCT ON (controller_id) * FROM wireless_collections WHERE controller_id IN ? "+
		"ORDER BY controller_id, id DESC", ids).Scan(&last).Error; err != nil {
		return nil, fmt.Errorf("wireless: last collections: %w", err)
	}
	var coverage []Coverage
	if err := db.Where("controller_id IN ? AND dimension IN ?", ids, []string{DimAccessPoints, DimClients}).Find(&coverage).Error; err != nil {
		return nil, fmt.Errorf("wireless: controller summary coverage: %w", err)
	}
	cutoff := s.now().Add(-s.cfg.StaleAfter)
	for _, c := range coverage {
		row := out[c.ControllerID]
		ev := coverageView(c, cutoff)
		if c.Dimension == DimClients {
			row.ClientCoverage = &ev
		} else {
			row.APCoverage = &ev
		}
		out[c.ControllerID] = row
	}
	for _, a := range aps {
		r := out[a.ControllerID]
		r.AccessPoints, r.OnlineAPs = a.Total, a.Online
		out[a.ControllerID] = r
	}
	for _, c := range clients {
		r := out[c.ControllerID]
		r.Clients = c.N
		out[c.ControllerID] = r
	}
	for i := range last {
		r := out[last[i].ControllerID]
		r.LastCollection = &last[i]
		out[last[i].ControllerID] = r
	}
	return out, nil
}

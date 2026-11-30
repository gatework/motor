package wireless

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"gorm.io/gorm"

	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/page"
)

// detailLimit bounds each child list of an AP detail; counts are exact.
const detailLimit = 200

// ResourceFilter selects a controller's APs, radios, BSSes or clients.
// Fields a resource does not have are ignored.
type ResourceFilter struct {
	page.Query

	Keyword string `form:"keyword"`
	AP      string `form:"ap"`
	ExactAP bool   `form:"exactAp"`
	SSID    string `form:"ssid"`
	Band    string `form:"band"`
	Status  string `form:"status"`
	VLAN    *int   `form:"vlan"`
	MAC     string `form:"mac"`
	IP      string `form:"ip"`
	Group   string `form:"group"`
	Present *bool  `form:"present"`
}

// ClientSearch locates clients across controllers.
type ClientSearch struct {
	ResourceFilter

	ControllerID int64 `form:"controllerId"`
}

// ClientRow is a client with the name of its controller.
type ClientRow struct {
	Client

	ControllerName string        `json:"controllerName"`
	Coverage       *CoverageView `json:"coverage"`
}

// APDetail is an AP with its radios, BSSes and clients.
type APDetail struct {
	AccessPoint AccessPoint    `json:"accessPoint"`
	Uplink      *device.Device `json:"uplink"`
	Radios      []Radio        `json:"radios"`
	BSSes       []BSS          `json:"bsses"`
	Clients     []Client       `json:"clients"`
	Counts      Counts         `json:"counts"`
}

// ClientDetail is a client with the AP and BSS it is associated with.
type ClientDetail struct {
	Client      Client       `json:"client"`
	AccessPoint *AccessPoint `json:"accessPoint"`
	BSS         *BSS         `json:"bss"`
}

// AccessPoints returns one page of a controller's APs.
func (s *Service) AccessPoints(ctx context.Context, id int64, f ResourceFilter) (page.Result[AccessPoint], error) {
	return listResources[AccessPoint](ctx, s, id, f, apOrder, apFilter(f))
}

// Radios returns one page of a controller's radios.
func (s *Service) Radios(ctx context.Context, id int64, f ResourceFilter) (page.Result[Radio], error) {
	return listResources[Radio](ctx, s, id, f, radioOrder, radioFilter(f))
}

// BSSes returns one page of a controller's BSSes.
func (s *Service) BSSes(ctx context.Context, id int64, f ResourceFilter) (page.Result[BSS], error) {
	return listResources[BSS](ctx, s, id, f, bssOrder, bssFilter(f))
}

// Clients returns one page of a controller's clients.
func (s *Service) Clients(ctx context.Context, id int64, f ResourceFilter) (page.Result[Client], error) {
	return listResources[Client](ctx, s, id, f, clientOrder, clientFilter(f))
}

// SearchClients locates clients across every controller, or one.
func (s *Service) SearchClients(ctx context.Context, f ClientSearch) (page.Result[ClientRow], error) {
	q := clientFilter(f.ResourceFilter)(s.db.WithContext(ctx).Model(&Client{}))
	if f.ControllerID > 0 {
		q = q.Where("controller_id = ?", f.ControllerID)
	}
	res, err := database.Paginate[Client](q.Order(clientOrder), f.Query)
	if err != nil {
		return page.Result[ClientRow]{}, fmt.Errorf("wireless: search clients: %w", err)
	}
	ids := make([]int64, 0, len(res.List))
	for _, c := range res.List {
		ids = append(ids, c.ControllerID)
	}
	names, err := s.inventory.Lookup(ctx, ids)
	if err != nil {
		return page.Result[ClientRow]{}, fmt.Errorf("wireless: client controllers: %w", err)
	}
	coverage, err := s.clientCoverage(ctx, ids)
	if err != nil {
		return page.Result[ClientRow]{}, err
	}
	return page.Map(res, func(c Client) ClientRow {
		row := ClientRow{Client: c, ControllerName: names[c.ControllerID].Name}
		if ev, ok := coverage[c.ControllerID]; ok {
			ev.Stale = ev.Stale || ev.CompleteAt == nil || !ev.CompleteAt.Equal(c.ObservedAt)
			row.Coverage = &ev
		}
		return row
	}), nil
}

// AccessPoint returns one AP with its children.
func (s *Service) AccessPoint(ctx context.Context, id int64) (APDetail, error) {
	ap, err := s.ap(ctx, id)
	if err != nil {
		return APDetail{}, err
	}
	out := APDetail{AccessPoint: ap, Radios: []Radio{}, BSSes: []BSS{}, Clients: []Client{}}
	db := s.db.WithContext(ctx)
	scope := func(model any) *gorm.DB {
		return db.Model(model).Where("controller_id = ? AND ap_name = ?", ap.ControllerID, ap.Name)
	}
	for _, c := range []struct {
		model any
		dst   any
		count *int64
		order string
	}{
		{&Radio{}, &out.Radios, &out.Counts.Radios, "radio_id, id"},
		{&BSS{}, &out.BSSes, &out.Counts.BSSes, "radio_id, ssid, id"},
		{&Client{}, &out.Clients, &out.Counts.Clients, "mac, id"},
	} {
		if err := scope(c.model).Count(c.count).Error; err != nil {
			return APDetail{}, fmt.Errorf("wireless: count ap children %d: %w", id, err)
		}
		if err := scope(c.model).Order(c.order).Limit(detailLimit).Find(c.dst).Error; err != nil {
			return APDetail{}, fmt.Errorf("wireless: ap children %d: %w", id, err)
		}
	}
	out.Counts.AccessPoints = 1
	if ap.NeighborDeviceID != nil {
		up, err := s.inventory.Lookup(ctx, []int64{*ap.NeighborDeviceID})
		if err != nil {
			return APDetail{}, fmt.Errorf("wireless: ap uplink %d: %w", id, err)
		}
		if d, ok := up[*ap.NeighborDeviceID]; ok {
			out.Uplink = &d
		}
	}
	return out, nil
}

// Client returns one client with its AP and BSS.
func (s *Service) Client(ctx context.Context, id int64) (ClientDetail, error) {
	var c Client
	db := s.db.WithContext(ctx)
	err := db.Take(&c, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ClientDetail{}, ErrClientNotFound
	}
	if err != nil {
		return ClientDetail{}, fmt.Errorf("wireless: client %d: %w", id, err)
	}
	out := ClientDetail{Client: c}
	if c.APName != "" {
		var aps []AccessPoint
		if err := db.Where("controller_id = ? AND name = ?", c.ControllerID, c.APName).Limit(1).Find(&aps).Error; err != nil {
			return ClientDetail{}, fmt.Errorf("wireless: client ap %d: %w", id, err)
		}
		if len(aps) == 1 {
			out.AccessPoint = &aps[0]
		}
	}
	if c.BSSID != "" {
		var bss []BSS
		if err := db.Where("controller_id = ? AND bssid = ?", c.ControllerID, c.BSSID).Order("id").Limit(1).Find(&bss).Error; err != nil {
			return ClientDetail{}, fmt.Errorf("wireless: client bss %d: %w", id, err)
		}
		if len(bss) == 1 {
			out.BSS = &bss[0]
		}
	}
	return out, nil
}

func (s *Service) ap(ctx context.Context, id int64) (AccessPoint, error) {
	var ap AccessPoint
	err := s.db.WithContext(ctx).Take(&ap, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return AccessPoint{}, ErrAPNotFound
	}
	if err != nil {
		return AccessPoint{}, fmt.Errorf("wireless: ap %d: %w", id, err)
	}
	return ap, nil
}

// listResources pages one resource of a controller after checking that the
// controller exists.
func listResources[T any](ctx context.Context, s *Service, id int64, f ResourceFilter, order string,
	filter func(*gorm.DB) *gorm.DB,
) (page.Result[T], error) {
	if _, err := s.controller(ctx, id); err != nil {
		return page.Result[T]{}, err
	}
	var model T
	q := filter(s.db.WithContext(ctx).Model(&model).Where("controller_id = ?", id))
	res, err := database.Paginate[T](q.Order(order), f.Query)
	if err != nil {
		return page.Result[T]{}, fmt.Errorf("wireless: list %T: %w", model, err)
	}
	return res, nil
}

// allResources returns every row of one resource of a controller, for
// export.
func allResources[T any](ctx context.Context, s *Service, id int64, order string, filter func(*gorm.DB) *gorm.DB) ([]T, error) {
	if _, err := s.controller(ctx, id); err != nil {
		return nil, err
	}
	var out []T
	if err := filter(s.db.WithContext(ctx).Model(new(T)).Where("controller_id = ?", id)).Order(order).Find(&out).Error; err != nil {
		return nil, fmt.Errorf("wireless: export %T: %w", out, err)
	}
	return out, nil
}

// Orders of the resource lists and exports.
const (
	apOrder     = "name, id"
	radioOrder  = "ap_name, radio_id, id"
	bssOrder    = "ap_name, radio_id, ssid, id"
	clientOrder = "mac, id"
)

func apFilter(f ResourceFilter) func(*gorm.DB) *gorm.DB {
	return func(q *gorm.DB) *gorm.DB {
		q = keyword(q, f.Keyword, "name", "mac", "management_ip", "serial", "alias", "location", "owner")
		q = equal(q, map[string]string{"group_name": f.Group, "status": f.Status, "mac": f.MAC, "management_ip": f.IP})
		if f.Present != nil {
			q = q.Where("present = ?", *f.Present)
		}
		return apName(q, "name", f)
	}
}

func radioFilter(f ResourceFilter) func(*gorm.DB) *gorm.DB {
	return func(q *gorm.DB) *gorm.DB {
		q = keyword(q, f.Keyword, "ap_name", "protocol")
		q = equal(q, map[string]string{"band": f.Band, "status": f.Status})
		return apName(q, "ap_name", f)
	}
}

func bssFilter(f ResourceFilter) func(*gorm.DB) *gorm.DB {
	return func(q *gorm.DB) *gorm.DB {
		q = keyword(q, f.Keyword, "ap_name", "ssid", "bssid", "profile")
		q = equal(q, map[string]string{"ssid": f.SSID, "status": f.Status})
		q = vlan(q, f.VLAN)
		return apName(q, "ap_name", f)
	}
}

func clientFilter(f ResourceFilter) func(*gorm.DB) *gorm.DB {
	return func(q *gorm.DB) *gorm.DB {
		q = keyword(q, f.Keyword, "mac", "ip", "ipv6", "username", "ap_name", "ssid")
		q = equal(q, map[string]string{"ssid": f.SSID, "band": f.Band, "status": f.Status, "mac": f.MAC, "ip": f.IP})
		q = vlan(q, f.VLAN)
		return apName(q, "ap_name", f)
	}
}

// keyword matches s case-insensitively in any of columns.
func keyword(q *gorm.DB, s string, columns ...string) *gorm.DB {
	if s == "" {
		return q
	}
	like := database.Like(s)
	conds := make([]string, 0, len(columns))
	args := make([]any, 0, len(columns))
	for _, c := range columns {
		conds = append(conds, c+" ILIKE ?")
		args = append(args, like)
	}
	return q.Where("("+strings.Join(conds, " OR ")+")", args...)
}

// equal adds column = value for every non-empty value.
func equal(q *gorm.DB, values map[string]string) *gorm.DB {
	for col, v := range values {
		if v != "" {
			q = q.Where(col+" = ?", v)
		}
	}
	return q
}

func vlan(q *gorm.DB, v *int) *gorm.DB {
	if v == nil {
		return q
	}
	return q.Where("vlan = ?", *v)
}

// apName filters by AP name, exactly or as a substring.
func apName(q *gorm.DB, column string, f ResourceFilter) *gorm.DB {
	switch {
	case f.AP == "":
		return q
	case f.ExactAP:
		return q.Where(column+" = ?", f.AP)
	}
	return q.Where(column+" ILIKE ?", database.Like(f.AP))
}

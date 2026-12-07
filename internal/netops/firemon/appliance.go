package firemon

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/page"
)

// ApplianceState is where a physical firewall is in its lifecycle.
type ApplianceState string

// Appliance states. Discovery creates discovered appliances; onboarding
// makes them managed members of a cluster.
const (
	ApplianceDiscovered ApplianceState = "discovered"
	ApplianceManaged    ApplianceState = "managed"
	ApplianceIgnored    ApplianceState = "ignored"
	ApplianceRetired    ApplianceState = "retired"
)

// Appliance is one physical firewall of the device inventory.
type Appliance struct {
	ID           int64          `json:"id"`
	DeviceID     int64          `json:"deviceId"`
	Name         string         `json:"name"`
	Vendor       string         `json:"vendor"`
	State        ApplianceState `json:"state"`
	ClusterID    *int64         `json:"clusterId"`
	ObservedRole string         `json:"observedRole"`
	ObservedAt   *time.Time     `json:"observedAt"`
	DiscoveredAt time.Time      `json:"discoveredAt"`
	OnboardedAt  *time.Time     `json:"onboardedAt"`
	OnboardedBy  *int64         `json:"-"`
	Version      int64          `json:"version"`
	CreatedAt    time.Time      `json:"createdAt"`
	UpdatedAt    time.Time      `json:"updatedAt"`
}

// TableName implements gorm's tabler.
func (Appliance) TableName() string { return "firemon_appliances" }

// HA roles of an appliance: the one its cluster designates, and the one the
// device reports.
const (
	RoleActive  = "active"
	RoleStandby = "standby"
)

// ApplianceFilter selects appliances for a list.
type ApplianceFilter struct {
	page.Query

	Keyword   string         `form:"keyword"`
	State     ApplianceState `form:"state" binding:"omitempty,oneof=discovered managed ignored retired"`
	ClusterID int64          `form:"clusterId"`
	DeviceID  int64          `form:"deviceId"`
	GroupID   int64          `form:"groupId"`
	Vendor    string         `form:"vendor"`
}

// ApplianceView is an appliance with its inventory facts, its cluster and,
// while it waits to be onboarded, the cluster discovery suggests.
type ApplianceView struct {
	Appliance

	IP           string `json:"ip"`
	Model        string `json:"model"`
	Software     string `json:"software"`
	DeviceStatus string `json:"deviceStatus"`
	ClusterName  string `json:"clusterName"`
	// Role is the HA role the cluster designates: active or standby.
	Role string `json:"role"`
	// RoleMismatch is true when the device last reported another role.
	RoleMismatch bool              `json:"roleMismatch"`
	Suggestion   *Suggestion       `json:"suggestion,omitempty"`
	Instances    []InstanceView    `json:"instances"`
	Connection   access.Connection `json:"connection"`
	GroupID      *int64            `json:"groupId"`
}

// Suggestion is the cluster discovery proposes for appliances waiting to be
// onboarded: HA peers share a name base ("X-FW01" with "X-FW02") and a vendor.
type Suggestion struct {
	Name              string  `json:"name"`
	ApplianceIDs      []int64 `json:"applianceIds"`
	ActiveApplianceID int64   `json:"activeApplianceId"`
}

// DiscoveryResult counts what one discovery changed.
type DiscoveryResult struct {
	Added   int `json:"added"`
	Updated int `json:"updated"`
	Removed int `json:"removed"`
}

// haBase is the cluster part of "<base>-FW<nn>" or "<base>FW<nn>".
var haBase = regexp.MustCompile(`(?i)^(.+?)-?FW0*\d+$`)

// Discover reads the device inventory and records every firewall it holds
// as an appliance. New ones wait to be onboarded; appliances never
// onboarded whose device is no longer a firewall in service are dropped.
// Inventory names and the inferred vendor of waiting appliances follow the
// inventory.
func (s *Service) Discover(ctx context.Context) (DiscoveryResult, error) {
	var out DiscoveryResult
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var devs []device.Device
		if err := tx.Where("(type = ? OR role = ?) AND status <> ?", device.Firemon, device.Firemon, device.StatusRetired).
			Order("id").Find(&devs).Error; err != nil {
			return fmt.Errorf("firemon: discover devices: %w", err)
		}
		var known []Appliance
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Find(&known).Error; err != nil {
			return fmt.Errorf("firemon: discover appliances: %w", err)
		}
		byDevice := make(map[int64]Appliance, len(known))
		for _, a := range known {
			byDevice[a.DeviceID] = a
		}
		now := s.now()
		seen := map[int64]bool{}
		for _, d := range devs {
			seen[d.ID] = true
			a, ok := byDevice[d.ID]
			if !ok {
				row := Appliance{DeviceID: d.ID, Name: d.Name, Vendor: inferVendor(d), State: ApplianceDiscovered, DiscoveredAt: now, Version: 1}
				if err := tx.Create(&row).Error; err != nil {
					return fmt.Errorf("firemon: add appliance: %w", err)
				}
				out.Added++
				continue
			}
			changed, err := followInventory(tx, a, d, now)
			if err != nil {
				return err
			}
			if changed {
				out.Updated++
			}
		}
		var err error
		out.Removed, err = dropUndiscovered(tx, known, seen)
		return err
	})
	return out, err
}

// followInventory updates an appliance's name, and the vendor of one not
// managed yet, from its device.
func followInventory(tx *gorm.DB, a Appliance, d device.Device, now time.Time) (bool, error) {
	update := map[string]any{}
	if a.Name != d.Name {
		update["name"] = d.Name
	}
	if v := inferVendor(d); a.State != ApplianceManaged && v != "" && v != a.Vendor {
		update["vendor"] = v
	}
	if len(update) == 0 {
		return false, nil
	}
	update["updated_at"], update["version"] = now, gorm.Expr("version + 1")
	if err := tx.Model(&Appliance{}).Where("id = ?", a.ID).Updates(update).Error; err != nil {
		return false, fmt.Errorf("firemon: update appliance %d: %w", a.ID, err)
	}
	return true, nil
}

// dropUndiscovered deletes the appliances never onboarded whose device is
// no longer a firewall in service.
func dropUndiscovered(tx *gorm.DB, known []Appliance, seen map[int64]bool) (int, error) {
	var gone []int64
	for _, a := range known {
		if !seen[a.DeviceID] && a.State == ApplianceDiscovered && a.OnboardedAt == nil {
			gone = append(gone, a.ID)
		}
	}
	if len(gone) == 0 {
		return 0, nil
	}
	if err := tx.Where("id IN ?", gone).Delete(&Appliance{}).Error; err != nil {
		return 0, fmt.Errorf("firemon: drop appliances: %w", err)
	}
	return len(gone), nil
}

// Appliances returns one page of appliances by name. Appliances waiting to
// be onboarded carry the cluster discovery suggests.
func (s *Service) Appliances(ctx context.Context, f ApplianceFilter) (page.Result[ApplianceView], error) {
	q := s.db.WithContext(ctx).Model(&Appliance{})
	if f.Keyword != "" {
		q = q.Where("name ILIKE ? OR device_id IN (SELECT id FROM devices WHERE host(ip) LIKE ?)", database.Like(f.Keyword), database.Like(f.Keyword))
	}
	if f.DeviceID > 0 {
		q = q.Where("device_id = ?", f.DeviceID)
	}
	if f.GroupID > 0 {
		q = q.Where("device_id IN (SELECT id FROM devices WHERE group_id = ?)", f.GroupID)
	}
	if f.Vendor != "" {
		q = q.Where("vendor = ?", f.Vendor)
	}
	if f.State != "" {
		q = q.Where("state = ?", f.State)
	}
	if f.ClusterID > 0 {
		q = q.Where("cluster_id = ?", f.ClusterID)
	}
	res, err := database.Paginate[Appliance](q.Order("name, id"), f.Query)
	if err != nil {
		return page.Result[ApplianceView]{}, fmt.Errorf("firemon: list appliances: %w", err)
	}
	views, err := s.applianceViews(ctx, res.List)
	if err != nil {
		return page.Result[ApplianceView]{}, err
	}
	return page.Result[ApplianceView]{List: views, Count: res.Count, PageIndex: res.PageIndex, PageSize: res.PageSize}, nil
}

// Appliance returns one appliance.
func (s *Service) Appliance(ctx context.Context, id int64) (ApplianceView, error) {
	a, err := s.appliance(ctx, s.db, id)
	if err != nil {
		return ApplianceView{}, err
	}
	views, err := s.applianceViews(ctx, []Appliance{a})
	if err != nil {
		return ApplianceView{}, err
	}
	return views[0], nil
}

// ApplianceConnection returns the effective connection of this appliance's inventory device.
func (s *Service) ApplianceConnection(ctx context.Context, id int64) (access.Connection, error) {
	a, err := s.appliance(ctx, s.db, id)
	if err != nil {
		return access.Connection{}, err
	}
	return s.connections.Effective(ctx, a.DeviceID)
}

// SetApplianceConnection writes a versioned override for this appliance's inventory device.
func (s *Service) SetApplianceConnection(ctx context.Context, actor, id int64, in access.ConnectionInput) (access.Connection, error) {
	a, err := s.appliance(ctx, s.db, id)
	if err != nil {
		return access.Connection{}, err
	}
	return s.connections.Set(ctx, actor, a.DeviceID, in)
}

func (s *Service) appliance(ctx context.Context, db *gorm.DB, id int64) (Appliance, error) {
	var a Appliance
	if err := db.WithContext(ctx).Take(&a, id).Error; err != nil {
		return Appliance{}, notFound(err, ErrApplianceNotFound, "load appliance")
	}
	return a, nil
}

func (s *Service) applianceViews(ctx context.Context, list []Appliance) ([]ApplianceView, error) {
	out := make([]ApplianceView, len(list))
	if len(list) == 0 {
		return out, nil
	}
	deviceIDs := make([]int64, 0, len(list))
	var clusterIDs []int64
	for _, a := range list {
		deviceIDs = append(deviceIDs, a.DeviceID)
		if a.ClusterID != nil {
			clusterIDs = append(clusterIDs, *a.ClusterID)
		}
	}
	var devs []device.Device
	if err := s.db.WithContext(ctx).Table("devices").Select("devices.*, host(ip) AS ip").Where("id IN ?", deviceIDs).Scan(&devs).Error; err != nil {
		return nil, fmt.Errorf("firemon: appliance devices: %w", err)
	}
	connections, err := s.connections.ForDevices(ctx, devs)
	if err != nil {
		return nil, err
	}
	devByID := make(map[int64]device.Device, len(devs))
	for _, dev := range devs {
		devByID[dev.ID] = dev
	}
	var instances []Instance
	if err := s.db.WithContext(ctx).Where("device_id IN ?", deviceIDs).Order("id").Find(&instances).Error; err != nil {
		return nil, fmt.Errorf("firemon: appliance instances: %w", err)
	}
	views, err := s.views(ctx, instances)
	if err != nil {
		return nil, err
	}
	byDevice := map[int64][]InstanceView{}
	for _, v := range views {
		if v.DeviceID != nil {
			byDevice[*v.DeviceID] = append(byDevice[*v.DeviceID], v)
		}
	}
	clusters := map[int64]Cluster{}
	if len(clusterIDs) > 0 {
		var rows []Cluster
		if err := s.db.WithContext(ctx).Where("id IN ?", clusterIDs).Find(&rows).Error; err != nil {
			return nil, fmt.Errorf("firemon: appliance clusters: %w", err)
		}
		for _, c := range rows {
			clusters[c.ID] = c
		}
	}
	suggestions, err := s.suggestions(ctx)
	if err != nil {
		return nil, err
	}
	for i, a := range list {
		d := devByID[a.DeviceID]
		v := ApplianceView{Appliance: a, IP: d.IP, Model: d.Model, Software: d.OSVersion, DeviceStatus: string(d.Status), GroupID: d.GroupID, Connection: connections[d.ID], Instances: nonNilSlice(byDevice[a.DeviceID])}
		if a.ClusterID != nil {
			c := clusters[*a.ClusterID]
			v.ClusterName, v.Role = c.Name, designatedRole(c.ActiveApplianceID, a.ID)
			v.RoleMismatch = v.Role != "" && a.ObservedRole != "" && a.ObservedRole != v.Role
		}
		if a.State == ApplianceDiscovered {
			v.Suggestion = suggestions[a.ID]
		}
		out[i] = v
	}
	return out, nil
}

// suggestions groups the appliances waiting to be onboarded into the
// clusters their names and vendors suggest, by appliance.
func (s *Service) suggestions(ctx context.Context) (map[int64]*Suggestion, error) {
	var waiting []Appliance
	if err := s.db.WithContext(ctx).Select("id, name, vendor, observed_role").Where("state = ?", ApplianceDiscovered).
		Order("name, id").Find(&waiting).Error; err != nil {
		return nil, fmt.Errorf("firemon: waiting appliances: %w", err)
	}
	groups := map[string][]Appliance{}
	var keys []string
	for _, a := range waiting {
		base := a.Name
		if m := haBase.FindStringSubmatch(a.Name); m != nil {
			base = m[1]
		}
		k := strings.ToUpper(base) + "\x00" + a.Vendor
		if _, ok := groups[k]; !ok {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], a)
	}
	out := map[int64]*Suggestion{}
	for _, k := range keys {
		members := groups[k]
		sg := &Suggestion{Name: members[0].Name}
		if len(members) == 1 {
			sg.ActiveApplianceID = members[0].ID
		}
		if len(members) > 1 {
			sg.Name = strings.SplitN(k, "\x00", 2)[0]
			if m := haBase.FindStringSubmatch(members[0].Name); m != nil {
				sg.Name = m[1]
			}
		}
		for _, a := range members {
			sg.ApplianceIDs = append(sg.ApplianceIDs, a.ID)

			out[a.ID] = sg
		}
	}
	return out, nil
}

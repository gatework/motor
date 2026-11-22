package firewall

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/page"
)

// DomainInput creates or edits a network domain.
type DomainInput struct {
	Name        string `json:"name" binding:"required,max=120"`
	Description string `json:"description" binding:"max=1000"`
	Version     int64  `json:"version"`
}

// DomainView is a domain with how many firewalls it holds.
type DomainView struct {
	Domain

	InstanceCount int `json:"instanceCount"`
}

// InstanceInput registers an inventory or offline firewall. An empty vendor for a device is
// inferred from inventory; a zero domain is the default domain.
type InstanceInput struct {
	ManagementIP string `json:"managementIp" binding:"max=64"`
	Cluster      string `json:"cluster" binding:"max=120"`
	ClusterRole  string `json:"clusterRole" binding:"omitempty,oneof=active backup"`
	DeviceID     int64  `json:"deviceId" binding:"min=0"`
	DomainID     int64  `json:"domainId" binding:"min=0"`
	Name         string `json:"name" binding:"max=160"`
	Vendor       string `json:"vendor" binding:"omitempty,oneof=paloalto srx huawei hillstone fortinet netscreen asa"`
	Context      string `json:"context" binding:"max=120"`
}

// InstanceUpdate renames an instance or moves it to another domain.
// Vendor and context are fixed because snapshots depend on them.
type InstanceUpdate struct {
	Name     string `json:"name" binding:"required,max=160"`
	DomainID int64  `json:"domainId" binding:"required,gt=0"`
	Version  int64  `json:"version" binding:"required,gt=0"`
}

// InstanceFilter selects instances for a list.
type InstanceFilter struct {
	page.Query

	Keyword  string `form:"keyword"`
	DomainID int64  `form:"domainId"`
	DeviceID int64  `form:"deviceId"`
	Vendor   string `form:"vendor"`
	Offline  bool   `form:"offline"`
}

// InstanceView is an instance with its device and current snapshot state.
type InstanceView struct {
	Instance

	DeviceName       string     `json:"deviceName"`
	DeviceIP         string     `json:"deviceIp"`
	SnapshotComplete *bool      `json:"snapshotComplete"`
	SnapshotAt       *time.Time `json:"snapshotAt"`
}

// Settings is an instance's protection scope: the zones and networks whose
// policy hits matter to queries. Empty means everything is in scope.
type Settings struct {
	ZoneBindings      map[string][]string `json:"zoneBindings" binding:"max=200,dive,keys,required,max=200,endkeys,max=100,dive,required,max=100"`
	ProtectedZones    []string            `json:"protectedZones" binding:"max=200,dive,max=200"`
	ProtectedNetworks []string            `json:"protectedNetworks" binding:"max=1000,dive,max=100"`
	Version           int64               `json:"version" binding:"required,gt=0"`
}

// ZoneCoverage is one zone of the current snapshot.
type ZoneCoverage struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Networks      []string `json:"networks"`
	BoundNetworks []string `json:"boundNetworks"`
	Protected     bool     `json:"protected"`
}

// Coverage is what an instance protects according to its settings and
// current snapshot. Origin is networks, zones, all (no settings) or none
// (no snapshot).
type Coverage struct {
	InstanceID        int64          `json:"instanceId"`
	SnapshotID        *int64         `json:"snapshotId"`
	Complete          bool           `json:"complete"`
	Origin            string         `json:"origin"`
	Networks          []string       `json:"networks"`
	ProtectedZones    []string       `json:"protectedZones"`
	ProtectedNetworks []string       `json:"protectedNetworks"`
	Zones             []ZoneCoverage `json:"zones"`
	Version           int64          `json:"version"`
}

// Domains lists every domain, the default first.
func (s *Service) Domains(ctx context.Context) ([]DomainView, error) {
	var out []DomainView
	err := s.db.WithContext(ctx).Model(&Domain{}).
		Select("firewall_domains.*, (SELECT count(*) FROM firewall_instances i WHERE i.domain_id = firewall_domains.id) AS instance_count").
		Order("is_default DESC, name").Scan(&out).Error
	if err != nil {
		return nil, fmt.Errorf("firewall: list domains: %w", err)
	}
	if out == nil {
		out = []DomainView{}
	}
	return out, nil
}

// CreateDomain adds a domain.
func (s *Service) CreateDomain(ctx context.Context, in DomainInput) (Domain, error) {
	d := Domain{Name: strings.TrimSpace(in.Name), Description: in.Description, Version: 1}
	if err := s.db.WithContext(ctx).Create(&d).Error; err != nil {
		return Domain{}, writeError(err, ErrDomainTaken, nil, "create domain")
	}
	return d, nil
}

// UpdateDomain edits a domain at its version.
func (s *Service) UpdateDomain(ctx context.Context, id int64, in DomainInput) (Domain, error) {
	res := s.db.WithContext(ctx).Model(&Domain{}).Where("id = ? AND version = ?", id, in.Version).Updates(map[string]any{
		"name": strings.TrimSpace(in.Name), "description": in.Description,
		"version": gorm.Expr("version + 1"), "updated_at": s.now(),
	})
	if res.Error != nil {
		return Domain{}, writeError(res.Error, ErrDomainTaken, nil, "update domain")
	}
	if res.RowsAffected == 0 {
		if _, err := s.domain(ctx, id); err != nil {
			return Domain{}, err
		}
		return Domain{}, ErrConflict
	}
	return s.domain(ctx, id)
}

// DeleteDomain removes an unused, non-default domain at its version.
func (s *Service) DeleteDomain(ctx context.Context, id, version int64) error {
	d, err := s.domain(ctx, id)
	if err != nil {
		return err
	}
	if d.IsDefault {
		return ErrDomainDefault
	}
	res := s.db.WithContext(ctx).Where("id = ? AND version = ?", id, version).Delete(&Domain{})
	if res.Error != nil {
		return writeError(res.Error, nil, ErrDomainInUse, "delete domain")
	}
	return database.Affected(res, ErrConflict)
}

// Instances returns one page of instances ordered by name.
func (s *Service) Instances(ctx context.Context, f InstanceFilter) (page.Result[InstanceView], error) {
	q := s.db.WithContext(ctx).Model(&Instance{})
	if f.Keyword != "" {
		q = q.Where("name ILIKE ?", database.Like(f.Keyword))
	}
	if f.DomainID > 0 {
		q = q.Where("domain_id = ?", f.DomainID)
	}
	if f.DeviceID > 0 {
		q = q.Where("device_id = ?", f.DeviceID)
	}
	if f.Offline {
		q = q.Where("device_id IS NULL")
	}
	if f.Vendor != "" {
		q = q.Where("vendor = ?", f.Vendor)
	}
	res, err := database.Paginate[Instance](q.Order("name, id"), f.Query)
	if err != nil {
		return page.Result[InstanceView]{}, fmt.Errorf("firewall: list instances: %w", err)
	}
	views, err := s.views(ctx, res.List)
	if err != nil {
		return page.Result[InstanceView]{}, err
	}
	return page.Result[InstanceView]{List: views, Count: res.Count, PageIndex: res.PageIndex, PageSize: res.PageSize}, nil
}

// Instance returns one instance with its device and snapshot state.
func (s *Service) Instance(ctx context.Context, id int64) (InstanceView, error) {
	inst, err := s.instance(ctx, s.db, id)
	if err != nil {
		return InstanceView{}, err
	}
	views, err := s.views(ctx, []Instance{inst})
	if err != nil {
		return InstanceView{}, err
	}
	return views[0], nil
}

// CreateInstance registers a firewall, including an offline configuration source.
func (s *Service) CreateInstance(ctx context.Context, actor int64, in InstanceInput) (Instance, error) {
	if in.ClusterRole != "" && strings.TrimSpace(in.Cluster) == "" {
		return Instance{}, ErrCluster
	}
	if in.ManagementIP == "" {
		return s.createInstance(ctx, s.db, actor, in, nil)
	}
	if in.DeviceID != 0 || strings.TrimSpace(in.Name) == "" || !slices.Contains(Vendors, in.Vendor) {
		return Instance{}, ErrRegistration
	}
	var inst Instance
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		d, err := device.RegisterFirewall(ctx, tx, actor, strings.TrimSpace(in.ManagementIP), strings.TrimSpace(in.Name), in.Vendor)
		if err != nil {
			return err
		}
		if inferred := inferVendor(d); inferred != "" && inferred != in.Vendor {
			return ErrRegistration
		}
		in.DeviceID = d.ID
		inst, err = s.createInstance(ctx, tx, actor, in, &d)
		return err
	})
	return inst, err
}

func (s *Service) createInstance(ctx context.Context, db *gorm.DB, actor int64, in InstanceInput, registered *device.Device) (Instance, error) {
	var deviceID *int64
	vendor := in.Vendor
	name := strings.TrimSpace(in.Name)
	ctxName := strings.TrimSpace(in.Context)
	if in.DeviceID > 0 {
		var d device.Device
		if registered == nil {
			var err error
			if d, err = s.devices.Get(ctx, in.DeviceID); err != nil {
				return Instance{}, ErrDeviceNotFound
			}
		} else {
			d = *registered
		}
		if !isFirewall(d) {
			return Instance{}, ErrNotFirewall
		}
		deviceID = &d.ID
		if vendor == "" {
			vendor = inferVendor(d)
		}
		if name == "" {
			name = d.Name
			if ctxName != "" {
				name += "/" + ctxName
			}
		}
	}
	if name == "" {
		return Instance{}, ErrOfflineName
	}
	if !slices.Contains(Vendors, vendor) {
		return Instance{}, ErrVendor
	}
	domainID, err := s.domainOrDefault(ctx, in.DomainID)
	if err != nil {
		return Instance{}, err
	}
	inst := Instance{
		Cluster: strings.TrimSpace(in.Cluster), ClusterRole: in.ClusterRole,
		DeviceID: deviceID, DomainID: domainID, Name: name, Vendor: vendor, Context: ctxName,
		ProtectedZones: []string{}, ProtectedNetworks: []string{}, Version: 1, CreatedBy: &actor, UpdatedBy: &actor,
	}
	if err := db.WithContext(ctx).Create(&inst).Error; err != nil {
		return Instance{}, writeError(err, ErrInstanceTaken, ErrDeviceNotFound, "create instance")
	}
	return inst, nil
}

// UpdateInstance renames an instance or moves it to another domain.
func (s *Service) UpdateInstance(ctx context.Context, actor, id int64, in InstanceUpdate) (Instance, error) {
	if _, err := s.domain(ctx, in.DomainID); err != nil {
		return Instance{}, err
	}
	res := s.db.WithContext(ctx).Model(&Instance{}).Where("id = ? AND version = ?", id, in.Version).Updates(map[string]any{
		"name": strings.TrimSpace(in.Name), "domain_id": in.DomainID,
		"version": gorm.Expr("version + 1"), "updated_by": actor, "updated_at": s.now(),
	})
	if err := s.versioned(ctx, res, id); err != nil {
		return Instance{}, err
	}
	return s.instance(ctx, s.db, id)
}

// DeleteInstance removes an instance with its snapshots and work.
func (s *Service) DeleteInstance(ctx context.Context, id, version int64) error {
	res := s.db.WithContext(ctx).Where("id = ? AND version = ?", id, version).Delete(&Instance{})
	return s.versioned(ctx, res, id)
}

// SaveSettings replaces an instance's protection scope at its version.
// Zones must exist in the current snapshot.
func (s *Service) SaveSettings(ctx context.Context, actor, id int64, in Settings) (Coverage, error) {
	inst, err := s.instance(ctx, s.db, id)
	if err != nil {
		return Coverage{}, err
	}
	networks, err := normalizeNetworks(in.ProtectedNetworks)
	if err != nil {
		return Coverage{}, err
	}
	zones := uniqueSorted(in.ProtectedZones)
	bindings := storedBindings(inst)
	if in.ZoneBindings != nil {
		bindings, err = normalizeZoneBindings(in.ZoneBindings)
		if err != nil {
			return Coverage{}, err
		}
	}
	if len(zones) > 0 || len(bindings) > 0 {
		snap, err := s.currentSnapshot(ctx, inst)
		if err != nil || snap == nil {
			return Coverage{}, ErrZoneUnknown
		}
		known := zoneNetworks(*snap)
		for z := range bindings {
			if _, ok := known[z]; !ok {
				return Coverage{}, ErrZoneUnknown
			}
		}
		for _, z := range zones {
			if _, ok := known[z]; !ok {
				return Coverage{}, ErrZoneUnknown.WithMessage("当前快照中没有安全域 " + z)
			}
		}
	}
	res := s.db.WithContext(ctx).Model(&Instance{}).Where("id = ? AND version = ? AND current_snapshot_id IS NOT DISTINCT FROM ?", id, in.Version, inst.CurrentSnapshotID).Updates(map[string]any{
		"zone_bindings":   mustJSON(bindings),
		"protected_zones": pq.StringArray(zones), "protected_networks": pq.StringArray(networks),
		"version": gorm.Expr("version + 1"), "updated_by": actor, "updated_at": s.now(),
	})
	if err := s.versioned(ctx, res, id); err != nil {
		return Coverage{}, err
	}
	return s.Coverage(ctx, id)
}

// Coverage reports what an instance protects.
func (s *Service) Coverage(ctx context.Context, id int64) (Coverage, error) {
	inst, err := s.instance(ctx, s.db, id)
	if err != nil {
		return Coverage{}, err
	}
	snap, err := s.currentSnapshot(ctx, inst)
	if err != nil {
		return Coverage{}, err
	}
	out := Coverage{
		InstanceID: id, Origin: "none", Networks: []string{}, Zones: []ZoneCoverage{}, Version: inst.Version,
		ProtectedZones: nonNil(inst.ProtectedZones), ProtectedNetworks: nonNil(inst.ProtectedNetworks),
	}
	if snap == nil {
		return out, nil
	}
	out.SnapshotID, out.Complete = &snap.ID, snap.Complete
	names, err := s.zoneNames(ctx, snap.ID)
	if err != nil {
		return Coverage{}, err
	}
	sc := newScope(inst, *snap)
	bindings := storedBindings(inst)
	for zid, nets := range effectiveZoneNetworks(inst, *snap) {
		out.Zones = append(out.Zones, ZoneCoverage{ID: zid, Name: cmp.Or(names[zid], zid), Networks: nonNil(nets), BoundNetworks: nonNil(bindings[zid]), Protected: sc.zones[zid]})
	}
	slices.SortFunc(out.Zones, func(a, b ZoneCoverage) int { return strings.Compare(a.ID, b.ID) })
	out.Origin, out.Networks = sc.origin, formatRanges(sc.networks.Ranges())
	return out, nil
}

func (s *Service) views(ctx context.Context, list []Instance) ([]InstanceView, error) {
	out := make([]InstanceView, len(list))
	if len(list) == 0 {
		return out, nil
	}
	var deviceIDs, snapIDs []int64
	for _, i := range list {
		if i.DeviceID != nil {
			deviceIDs = append(deviceIDs, *i.DeviceID)
		}
		if i.CurrentSnapshotID != nil {
			snapIDs = append(snapIDs, *i.CurrentSnapshotID)
		}
	}
	var devs []struct {
		ID   int64
		Name string
		IP   string
	}
	if err := s.db.WithContext(ctx).Table("devices").Select("id, name, host(ip) AS ip").
		Where("id IN ?", deviceIDs).Scan(&devs).Error; err != nil {
		return nil, fmt.Errorf("firewall: instance devices: %w", err)
	}
	var snaps []Snapshot
	if len(snapIDs) > 0 {
		if err := s.db.WithContext(ctx).Select("id, complete, created_at, captured_at").Where("id IN ?", snapIDs).
			Find(&snaps).Error; err != nil {
			return nil, fmt.Errorf("firewall: instance snapshots: %w", err)
		}
	}
	for n, i := range list {
		out[n] = InstanceView{Instance: i}
		for _, d := range devs {
			if i.DeviceID != nil && d.ID == *i.DeviceID {
				out[n].DeviceName, out[n].DeviceIP = d.Name, d.IP
			}
		}
		for _, sn := range snaps {
			if i.CurrentSnapshotID != nil && sn.ID == *i.CurrentSnapshotID {
				out[n].SnapshotComplete, out[n].SnapshotAt = &sn.Complete, sn.CapturedAt
				if out[n].SnapshotAt == nil {
					out[n].SnapshotAt = &sn.CreatedAt
				}
			}
		}
	}
	return out, nil
}

func (s *Service) domain(ctx context.Context, id int64) (Domain, error) {
	var d Domain
	if err := s.db.WithContext(ctx).Take(&d, id).Error; err != nil {
		return Domain{}, notFound(err, ErrDomainNotFound, "load domain")
	}
	return d, nil
}

func (s *Service) domainOrDefault(ctx context.Context, id int64) (int64, error) {
	if id > 0 {
		d, err := s.domain(ctx, id)
		return d.ID, err
	}
	var d Domain
	if err := s.db.WithContext(ctx).Take(&d, "is_default").Error; err != nil {
		return 0, notFound(err, ErrDomainNotFound, "default domain")
	}
	return d.ID, nil
}

func (s *Service) instance(ctx context.Context, db *gorm.DB, id int64) (Instance, error) {
	var i Instance
	if err := db.WithContext(ctx).Take(&i, id).Error; err != nil {
		return Instance{}, notFound(err, ErrInstanceNotFound, "load instance")
	}
	return i, nil
}

// versioned turns a conditional write of an instance into not found or a
// version conflict.
func (s *Service) versioned(ctx context.Context, res *gorm.DB, id int64) error {
	if res.Error != nil {
		return fmt.Errorf("firewall: write instance %d: %w", id, res.Error)
	}
	if res.RowsAffected > 0 {
		return nil
	}
	if _, err := s.instance(ctx, s.db, id); err != nil {
		return err
	}
	return ErrConflict
}

func (s *Service) currentSnapshot(ctx context.Context, inst Instance) (*Snapshot, error) {
	if inst.CurrentSnapshotID == nil {
		return nil, nil //nolint:nilnil // an instance without a snapshot is normal
	}
	var snap Snapshot
	if err := s.db.WithContext(ctx).Take(&snap, *inst.CurrentSnapshotID).Error; err != nil {
		return nil, notFound(err, ErrSnapshotNotFound, "current snapshot")
	}
	return &snap, nil
}

func (s *Service) zoneNames(ctx context.Context, snapshotID int64) (map[string]string, error) {
	var rows []struct{ NativeID, Name string }
	if err := s.db.WithContext(ctx).Model(&Object{}).Select("native_id, name").
		Where("snapshot_id = ? AND kind = ?", snapshotID, KindZone).Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("firewall: zone names: %w", err)
	}
	out := make(map[string]string, len(rows))
	for _, r := range rows {
		out[r.NativeID] = r.Name
	}
	return out, nil
}

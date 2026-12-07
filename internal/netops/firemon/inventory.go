package firemon

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/apperr"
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

// InstanceInput registers a policy context: of an onboarded appliance, of
// an inventory firewall onboarded on the way as a standalone cluster, of a
// firewall registered by management IP, or an offline configuration
// source. An empty vendor for a device is inferred from inventory; a zero
// domain is the default domain, or the cluster's for an onboarded one.
// HA groups are formed by onboarding (Onboard, AddMember).
type InstanceInput struct {
	onlyManaged  bool
	ManagementIP string `json:"managementIp" binding:"max=64"`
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

	Keyword   string `form:"keyword"`
	DomainID  int64  `form:"domainId"`
	DeviceID  int64  `form:"deviceId"`
	ClusterID int64  `form:"clusterId"`
	Vendor    string `form:"vendor"`
	Offline   bool   `form:"offline"`
	// Active keeps the contexts that represent their domain: offline ones
	// and those of each cluster's active appliance.
	Active          bool `form:"active"`
	IncludeArchived bool `form:"includeArchived"`
}

// Settings is an instance's protection scope: the zones and networks whose
// policy hits matter to queries. Empty means everything is in scope.
type Settings struct {
	SnapshotID         int64                 `json:"snapshotId,omitempty" binding:"omitempty,gt=0"`
	ExplicitProtection *bool                 `json:"explicitProtection,omitempty"`
	ZoneNotes          map[string]string     `json:"zoneNotes,omitempty" binding:"max=200,dive,keys,required,max=200,endkeys,max=200"`
	DomainRoutes       *ownershipRoutesInput `json:"domainRoutes,omitempty"`
	ZoneExclusions     map[string][]string   `json:"zoneExclusions" binding:"max=200,dive,keys,required,max=200,endkeys,max=100,dive,required,max=100"`
	ZoneBindings       map[string][]string   `json:"zoneBindings" binding:"max=200,dive,keys,required,max=200,endkeys,max=100,dive,required,max=100"`
	ProtectedZones     []string              `json:"protectedZones" binding:"max=200,dive,max=200"`
	ProtectedNetworks  []string              `json:"protectedNetworks" binding:"max=1000,dive,max=100"`
	Version            int64                 `json:"version" binding:"required,gt=0"`
}

// ZoneCoverage is one zone of the current snapshot.
type ZoneCoverage struct {
	ExcludedNetworks   []string `json:"excludedNetworks"`
	ConfiguredNetworks []string `json:"configuredNetworks"`
	ID                 string   `json:"id"`
	Name               string   `json:"name"`
	Networks           []string `json:"networks"`
	BoundNetworks      []string `json:"boundNetworks"`
	Protected          bool     `json:"protected"`
}

// Coverage is what an instance protects according to its settings and
// current snapshot. Origin is networks, zones, all (no settings) or none
// (no snapshot).
type Coverage struct {
	ExplicitProtection bool              `json:"explicitProtection"`
	ZoneNotes          map[string]string `json:"zoneNotes"`
	InstanceID         int64             `json:"instanceId"`
	SnapshotID         *int64            `json:"snapshotId"`
	Complete           bool              `json:"complete"`
	Origin             string            `json:"origin"`
	Networks           []string          `json:"networks"`
	ProtectedZones     []string          `json:"protectedZones"`
	ProtectedNetworks  []string          `json:"protectedNetworks"`
	Zones              []ZoneCoverage    `json:"zones"`
	Version            int64             `json:"version"`
}

// Domains lists every domain, the default first.
func (s *Service) Domains(ctx context.Context) ([]DomainView, error) {
	var out []DomainView
	err := s.db.WithContext(ctx).Model(&Domain{}).
		Select("firemon_domains.*, (SELECT count(*) FROM firemon_instances i WHERE i.domain_id = firemon_domains.id AND i.archived_at IS NULL) AS instance_count").
		Order("is_default DESC, name").Scan(&out).Error
	if err != nil {
		return nil, fmt.Errorf("firemon: list domains: %w", err)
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
	if !f.IncludeArchived {
		q = q.Where("archived_at IS NULL")
	}
	if f.Keyword != "" {
		q = q.Where("name ILIKE ?", database.Like(f.Keyword))
	}
	if f.DomainID > 0 {
		q = q.Where("domain_id = ?", f.DomainID)
	}
	if f.DeviceID > 0 {
		q = q.Where("device_id = ?", f.DeviceID)
	}
	if f.ClusterID > 0 {
		q = q.Where("cluster_id = ?", f.ClusterID)
	}
	if f.Offline {
		q = q.Where("device_id IS NULL")
	}
	if f.Active {
		q = activeOnly(q)
	}
	if f.Vendor != "" {
		q = q.Where("vendor = ?", f.Vendor)
	}
	res, err := database.Paginate[Instance](q.Order("name, id"), f.Query)
	if err != nil {
		return page.Result[InstanceView]{}, fmt.Errorf("firemon: list instances: %w", err)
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

// CreateInstance registers a policy context, including an offline
// configuration source.
func (s *Service) CreateInstance(ctx context.Context, actor int64, in InstanceInput) (Instance, error) {
	if in.ManagementIP == "" {
		var inst Instance
		err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			var err error
			inst, err = s.createInstance(ctx, tx, actor, in, nil)
			return err
		})
		return inst, err
	}
	if in.onlyManaged {
		return Instance{}, apperr.ErrForbidden
	}
	if in.DeviceID != 0 || strings.TrimSpace(in.Name) == "" || !slices.Contains(Vendors, in.Vendor) {
		return Instance{}, ErrRegistration
	}
	var inst Instance
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		d, err := device.RegisterFiremonDevice(ctx, tx, actor, strings.TrimSpace(in.ManagementIP), strings.TrimSpace(in.Name), in.Vendor)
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

func (s *Service) createInstance(ctx context.Context, tx *gorm.DB, actor int64, in InstanceInput, registered *device.Device) (Instance, error) {
	if in.DeviceID == 0 {
		return s.createOffline(ctx, tx, actor, in)
	}
	d := registered
	if d == nil {
		got, err := s.devices.Get(ctx, in.DeviceID)
		if err != nil {
			return Instance{}, ErrDeviceNotFound
		}
		d = &got
	}
	if !isFirewall(*d) {
		return Instance{}, ErrDeviceClassification
	}
	a, c, err := s.ensureManaged(ctx, tx, actor, *d, in)
	if err != nil {
		return Instance{}, err
	}
	if err := clusterIdle(tx, c.ID); err != nil {
		return Instance{}, err
	}
	domainID := cmp.Or(in.DomainID, c.DomainID)
	ctxName := strings.TrimSpace(in.Context)
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = a.Name
		if ctxName != "" {
			name += "/" + ctxName
		}
	}
	deviceID := d.ID
	inst := Instance{
		DeviceID: &deviceID, ClusterID: &c.ID, DomainID: domainID, Name: name, Vendor: c.Vendor, Context: ctxName,
		Version: 1, CreatedBy: &actor, UpdatedBy: &actor,
	}
	if err := insertMember(tx, &inst, in.DomainID); err != nil {
		return Instance{}, err
	}
	return inst, nil
}

func (s *Service) createOffline(ctx context.Context, tx *gorm.DB, actor int64, in InstanceInput) (Instance, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return Instance{}, ErrOfflineName
	}
	if !slices.Contains(Vendors, in.Vendor) {
		return Instance{}, ErrVendor
	}
	domainID, err := s.domainOrDefault(ctx, in.DomainID)
	if err != nil {
		return Instance{}, err
	}
	inst := Instance{
		DomainID: domainID, Name: name, Vendor: in.Vendor, Context: strings.TrimSpace(in.Context),
		Version: 1, CreatedBy: &actor, UpdatedBy: &actor,
	}
	if err := insertMember(tx, &inst, in.DomainID); err != nil {
		return Instance{}, err
	}
	return inst, nil
}

// UpdateInstance renames an instance or moves it to another domain.
func (s *Service) UpdateInstance(ctx context.Context, actor, id int64, in InstanceUpdate) (Instance, error) {
	if _, err := s.domain(ctx, in.DomainID); err != nil {
		return Instance{}, err
	}
	cur, err := s.instance(ctx, s.db, id)
	if err != nil {
		return Instance{}, err
	}
	name := strings.TrimSpace(in.Name)
	if err := s.editContext(ctx, cur, actor, in.Version, map[string]any{"domain_id": in.DomainID}, &name, nil); err != nil {
		return Instance{}, err
	}
	return s.instance(ctx, s.db, id)
}

// DeleteInstance archives an offline source or a named member context. The
// default context of a managed appliance leaves through Offboard.
func (s *Service) DeleteInstance(ctx context.Context, id, version int64) error {
	inst, err := s.instance(ctx, s.db, id)
	if err != nil {
		return err
	}
	if inst.Version != version {
		return ErrConflict
	}
	if inst.ArchivedAt != nil {
		return ErrArchived
	}
	if inst.DeviceID != nil && inst.Context == "" {
		return ErrApplianceState
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := lockIdleCluster(tx, inst.ClusterID); err != nil {
			return err
		}
		return database.Affected(tx.Model(&Instance{}).Where("id = ? AND version = ? AND archived_at IS NULL", id, version).
			Updates(map[string]any{"archived_at": s.now(), "version": gorm.Expr("version + 1")}), ErrConflict)
	})
}

// SaveSettings replaces an instance's protection scope at its version.
// Zones must exist in the current snapshot.
func (s *Service) SaveSettings(ctx context.Context, actor, id int64, in Settings) (Coverage, error) {
	inst, err := s.instance(ctx, s.db, id)
	if err != nil {
		return Coverage{}, err
	}
	if in.SnapshotID != 0 && (inst.CurrentSnapshotID == nil || in.SnapshotID != *inst.CurrentSnapshotID) {
		return Coverage{}, ErrConflict
	}
	networks, err := normalizeNetworks(in.ProtectedNetworks)
	if err != nil {
		return Coverage{}, err
	}
	zones := uniqueSorted(in.ProtectedZones)
	bindings, err := zoneChanges(in.ZoneBindings, inst.ZoneBindings)
	if err != nil {
		return Coverage{}, err
	}
	exclusions, err := zoneChanges(in.ZoneExclusions, inst.ZoneExclusions)
	if err != nil {
		return Coverage{}, err
	}
	used := slices.Clone(zones)
	used = slices.AppendSeq(used, maps.Keys(in.ZoneNotes))
	used = slices.AppendSeq(used, maps.Keys(bindings))
	used = slices.AppendSeq(used, maps.Keys(exclusions))
	if err := s.validateSettingsZones(ctx, inst, uniqueSorted(used)); err != nil {
		return Coverage{}, err
	}
	updates := map[string]any{
		"zone_exclusions": mustJSON(exclusions), "zone_bindings": mustJSON(bindings), "protected_zones": pq.StringArray(zones), "protected_networks": pq.StringArray(networks),
	}
	if in.ExplicitProtection != nil {
		updates["explicit_protection"] = *in.ExplicitProtection
	}
	if in.ZoneNotes != nil {
		updates["zone_notes"] = mustJSON(in.ZoneNotes)
	}
	if err := s.editContext(ctx, inst, actor, in.Version, updates, nil, in.DomainRoutes); err != nil {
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
		ExplicitProtection: inst.ExplicitProtection, ZoneNotes: map[string]string{},
		InstanceID: id, Origin: "none", Networks: []string{}, Zones: []ZoneCoverage{}, Version: inst.Version,
		ProtectedZones: nonNilSlice(inst.ProtectedZones), ProtectedNetworks: nonNilSlice(inst.ProtectedNetworks),
	}
	if len(inst.ZoneNotes) != 0 {
		if err := json.Unmarshal(inst.ZoneNotes, &out.ZoneNotes); err != nil {
			return Coverage{}, fmt.Errorf("firemon: read zone notes: %w", err)
		}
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
	configured := zoneNetworks(*snap)
	excluded := zoneRanges(inst.ZoneExclusions)
	for zid, nets := range effectiveZoneNetworks(inst, *snap) {
		out.Zones = append(out.Zones, ZoneCoverage{ConfiguredNetworks: nonNilSlice(configured[zid]), ExcludedNetworks: nonNilSlice(excluded[zid]), ID: zid, Name: cmp.Or(names[zid], zid), Networks: nonNilSlice(nets), BoundNetworks: nonNilSlice(bindings[zid]), Protected: sc.zones[zid]})
	}
	slices.SortFunc(out.Zones, func(a, b ZoneCoverage) int { return strings.Compare(a.ID, b.ID) })
	out.Origin, out.Networks = sc.origin, formatRanges(sc.networks.Ranges())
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
		return nil, fmt.Errorf("firemon: zone names: %w", err)
	}
	out := make(map[string]string, len(rows))
	for _, r := range rows {
		out[r.NativeID] = r.Name
	}
	return out, nil
}

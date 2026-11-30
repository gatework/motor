package firewall

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/database"
)

// OnboardInput onboards appliances, grouped into clusters, into a domain.
type OnboardInput struct {
	// DomainID is the initial domain of the enrolled contexts. Zero selects the default.
	DomainID int64            `json:"domainId" binding:"min=0"`
	Clusters []OnboardCluster `json:"clusters" binding:"required,min=1,max=100,dive"`
}

// OnboardCluster describes a standalone appliance or an HA group.
type OnboardCluster struct {
	// Name defaults to the name of the only appliance.
	Name         string  `json:"name" binding:"max=120"`
	ApplianceIDs []int64 `json:"applianceIds" binding:"required,min=1,max=8,dive,gt=0"`
	// ActiveApplianceID confirms the policy representative. Zero leaves HA pending.
	ActiveApplianceID int64 `json:"activeApplianceId" binding:"min=0"`
	// Vendor overrides the vendor inferred from inventory.
	Vendor   string   `json:"vendor" binding:"omitempty,oneof=hillstone paloalto"`
	Failover Failover `json:"failover" binding:"omitempty,oneof=manual"`
}

// OnboardResult is what onboarding created.
type OnboardResult struct {
	Clusters    []Cluster `json:"clusters"`
	InstanceIDs []int64   `json:"instanceIds"`
}

// Onboard creates the clusters, makes their appliances managed and gives
// each appliance its default policy context. All clusters are created or
// none.
func (s *Service) Onboard(ctx context.Context, actor int64, in OnboardInput) (OnboardResult, error) {
	var out OnboardResult
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		domainID, err := s.domainOrDefault(ctx, in.DomainID)
		if err != nil {
			return err
		}
		used := map[int64]bool{}
		for _, oc := range in.Clusters {
			for _, id := range oc.ApplianceIDs {
				if used[id] {
					return ErrOnboardInput.WithMessage("同一台防火墙不能加入两个集群")
				}
				used[id] = true
			}
			c, ids, err := s.onboardCluster(ctx, tx, actor, domainID, oc)
			if err != nil {
				return err
			}
			out.Clusters = append(out.Clusters, c)
			out.InstanceIDs = append(out.InstanceIDs, ids...)
		}
		return nil
	})
	if err != nil {
		return OnboardResult{}, err
	}
	return out, nil
}

func (s *Service) onboardCluster(ctx context.Context, tx *gorm.DB, actor, domainID int64, in OnboardCluster) (Cluster, []int64, error) {
	var members []Appliance
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id IN ?", in.ApplianceIDs).Order("id").Find(&members).Error; err != nil {
		return Cluster{}, nil, fmt.Errorf("firewall: onboard appliances: %w", err)
	}
	if len(members) != len(slices.Compact(slices.Sorted(slices.Values(in.ApplianceIDs)))) {
		return Cluster{}, nil, ErrApplianceNotFound
	}
	active := in.ActiveApplianceID
	if active == 0 && len(members) == 1 {
		active = members[0].ID
	}
	if len(members) == 0 || (active != 0 && !slices.ContainsFunc(members, func(a Appliance) bool { return a.ID == active })) {
		return Cluster{}, nil, ErrOnboardInput.WithMessage("请从集群成员中指定主设备")
	}
	vendor := in.Vendor
	for _, a := range members {
		if a.State != ApplianceDiscovered {
			return Cluster{}, nil, ErrApplianceState.WithMessage(a.Name + " 已纳管或已退役")
		}
		if in.Vendor == "" {
			vendor = cmp.Or(vendor, a.Vendor)
			if a.Vendor != "" && a.Vendor != vendor {
				return Cluster{}, nil, ErrOnboardInput.WithMessage("集群成员必须是同一厂商")
			}
		}
	}
	if !slices.Contains(Vendors, vendor) {
		return Cluster{}, nil, ErrVendor
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		if len(members) > 1 {
			return Cluster{}, nil, ErrOnboardInput.WithMessage("请输入集群名称")
		}
		name = members[0].Name
	}
	now := s.now()
	c := Cluster{
		DomainID: domainID, Name: name, Vendor: vendor, Failover: FailoverManual,
		ActiveApplianceID: active, Version: 1, CreatedBy: &actor, UpdatedBy: &actor,
	}
	if active != 0 {
		c.ConfirmedAt, c.ConfirmedBy = &now, &actor
	}
	if err := tx.Create(&c).Error; err != nil {
		return Cluster{}, nil, writeError(err, ErrClusterTaken, nil, "create cluster")
	}
	if err := recordConfirmation(tx, c, actor, now); err != nil {
		return Cluster{}, nil, err
	}
	var instanceIDs []int64
	for _, a := range members {
		res := tx.Model(&Appliance{}).Where("id = ? AND version = ? AND state = ?", a.ID, a.Version, ApplianceDiscovered).Updates(map[string]any{
			"state": ApplianceManaged, "cluster_id": c.ID, "vendor": vendor, "onboarded_at": now, "onboarded_by": actor,
			"version": gorm.Expr("version + 1"), "updated_at": now,
		})
		if err := database.Affected(res, ErrApplianceState); err != nil {
			return Cluster{}, nil, err
		}
		deviceID := a.DeviceID
		inst := Instance{
			DeviceID: &deviceID, ClusterID: &c.ID, DomainID: domainID, Name: a.Name, Vendor: vendor,
			ProtectedZones: []string{}, ProtectedNetworks: []string{}, Version: 1, CreatedBy: &actor, UpdatedBy: &actor,
		}
		if err := insertMember(tx, &inst, 0); err != nil {
			return Cluster{}, nil, err
		}
		instanceIDs = append(instanceIDs, inst.ID)
	}
	return c, instanceIDs, nil
}

// SetApplianceIgnored hides a waiting appliance from onboarding, or brings
// an ignored one back.
func (s *Service) SetApplianceIgnored(ctx context.Context, id, version int64, ignored bool) (ApplianceView, error) {
	from, to := []ApplianceState{ApplianceDiscovered}, ApplianceIgnored
	if !ignored {
		from, to = []ApplianceState{ApplianceIgnored, ApplianceRetired}, ApplianceDiscovered
	}
	res := s.db.WithContext(ctx).Model(&Appliance{}).Where("id = ? AND version = ? AND state IN ?", id, version, from).
		Updates(map[string]any{"state": to, "version": gorm.Expr("version + 1"), "updated_at": s.now()})
	if err := s.applianceWritten(ctx, res, id, version); err != nil {
		return ApplianceView{}, err
	}
	return s.Appliance(ctx, id)
}

// Offboard archives the member's evidence and retires the last member's cluster.
func (s *Service) Offboard(ctx context.Context, id, version int64) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		a, err := s.appliance(ctx, tx, id)
		if err != nil {
			return err
		}
		if a.Version != version {
			return ErrConflict
		}
		if a.ClusterID == nil || a.State != ApplianceManaged {
			return ErrApplianceState
		}
		var c Cluster
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&c, *a.ClusterID).Error; err != nil {
			return notFound(err, ErrClusterNotFound, "lock cluster")
		}
		if err := clusterIdle(tx, c.ID); err != nil {
			return err
		}
		var members int64
		if err := tx.Model(&Appliance{}).Where("cluster_id = ?", c.ID).Count(&members).Error; err != nil {
			return fmt.Errorf("firewall: count members: %w", err)
		}
		if members > 1 && c.ActiveApplianceID == id {
			return ErrActiveMember
		}
		now := s.now()
		res := tx.Model(&Appliance{}).Where("id = ? AND version = ? AND cluster_id = ?", id, version, c.ID).
			Updates(map[string]any{"state": ApplianceRetired, "cluster_id": nil, "observed_role": "", "observed_at": nil, "version": gorm.Expr("version + 1"), "updated_at": now})
		if err := database.Affected(res, ErrConflict); err != nil {
			return err
		}
		res = tx.Model(&Instance{}).Where("device_id = ? AND cluster_id = ? AND archived_at IS NULL", a.DeviceID, c.ID).
			Updates(map[string]any{"archived_at": now, "version": gorm.Expr("version + 1"), "updated_at": now})
		if res.Error != nil {
			return fmt.Errorf("firewall: archive member: %w", res.Error)
		}
		if members == 1 {
			return database.Affected(tx.Model(&Cluster{}).Where("id = ? AND version = ?", c.ID, c.Version).
				Updates(map[string]any{"retired_at": now, "version": gorm.Expr("version + 1"), "updated_at": now}), ErrConflict)
		}
		return bumpCluster(tx, c.ID, c.Version, now)
	})
}

// applianceWritten turns a conditional write into not found, a version
// conflict or a state error.
func (s *Service) applianceWritten(ctx context.Context, res *gorm.DB, id, version int64) error {
	if res.Error != nil {
		return fmt.Errorf("firewall: write appliance %d: %w", id, res.Error)
	}
	if res.RowsAffected > 0 {
		return nil
	}
	a, err := s.appliance(ctx, s.db, id)
	if err != nil {
		return err
	}
	if a.Version != version {
		return ErrConflict
	}
	return ErrApplianceState
}

// ensureManaged returns a member and its locked cluster, creating a standalone
// cluster on first enrollment. Topology changes lock the cluster before the member.
func (s *Service) ensureManaged(ctx context.Context, tx *gorm.DB, actor int64, d device.Device, in InstanceInput) (Appliance, Cluster, error) {
	var a Appliance
	err := tx.Take(&a, "device_id = ?", d.ID).Error
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		if in.onlyManaged {
			return Appliance{}, Cluster{}, apperr.ErrForbidden
		}
		a = Appliance{DeviceID: d.ID, Name: d.Name, Vendor: inferVendor(d), State: ApplianceDiscovered, DiscoveredAt: s.now(), Version: 1}
		if err := tx.WithContext(ctx).Create(&a).Error; err != nil {
			return Appliance{}, Cluster{}, writeError(err, ErrApplianceState, ErrDeviceNotFound, "add appliance")
		}
	case err != nil:
		return Appliance{}, Cluster{}, fmt.Errorf("firewall: load appliance: %w", err)
	}
	if a.State == ApplianceManaged && a.ClusterID != nil {
		c, err := s.cluster(ctx, tx.Clauses(clause.Locking{Strength: "UPDATE"}), *a.ClusterID)
		if err != nil {
			return Appliance{}, Cluster{}, err
		}
		if err := tx.Take(&a, "id = ? AND cluster_id = ? AND state = ?", a.ID, c.ID, ApplianceManaged).Error; err != nil {
			return Appliance{}, Cluster{}, notFound(err, ErrConflict, "recheck member")
		}
		if in.Vendor != "" && in.Vendor != c.Vendor {
			return Appliance{}, Cluster{}, ErrVendor
		}
		return a, c, nil
	}
	if in.onlyManaged {
		return Appliance{}, Cluster{}, apperr.ErrForbidden
	}
	if a.State != ApplianceDiscovered || a.OnboardedAt != nil || d.Status == device.StatusRetired {
		return Appliance{}, Cluster{}, ErrApplianceState
	}
	vendor := cmp.Or(in.Vendor, a.Vendor)
	if !slices.Contains(Vendors, vendor) {
		return Appliance{}, Cluster{}, ErrVendor
	}
	domainID, err := s.domainOrDefault(ctx, in.DomainID)
	if err != nil {
		return Appliance{}, Cluster{}, err
	}
	now := s.now()
	c := Cluster{
		DomainID: domainID, Name: a.Name, Vendor: vendor, Failover: FailoverManual, ActiveApplianceID: a.ID, ConfirmedBy: &actor, ConfirmedAt: &now,
		Version: 1, CreatedBy: &actor, UpdatedBy: &actor,
	}
	if err := tx.WithContext(ctx).Create(&c).Error; err != nil {
		return Appliance{}, Cluster{}, writeError(err, ErrClusterTaken, nil, "create cluster")
	}
	if err := recordConfirmation(tx, c, actor, now); err != nil {
		return Appliance{}, Cluster{}, err
	}
	if err := database.Affected(tx.WithContext(ctx).Model(&Appliance{}).Where("id = ? AND version = ?", a.ID, a.Version).Updates(map[string]any{
		"state": ApplianceManaged, "cluster_id": c.ID, "vendor": vendor, "onboarded_at": now, "onboarded_by": actor,
		"version": gorm.Expr("version + 1"), "updated_at": now,
	}), ErrConflict); err != nil {
		return Appliance{}, Cluster{}, fmt.Errorf("firewall: onboard appliance %d: %w", a.ID, err)
	}
	a.State, a.ClusterID, a.Vendor = ApplianceManaged, &c.ID, vendor
	return a, c, nil
}

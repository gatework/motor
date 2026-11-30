package firewall

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/page"
)

// Failover is the administrative policy for choosing a representative.
type Failover string

// FailoverManual requires an operator to confirm the representative.
const FailoverManual Failover = "manual"

// Cluster is one logical firewall: a standalone appliance or an HA group.
// Only its active appliance takes part in policy queries, designs and
// deployments.
type Cluster struct {
	ID                int64      `json:"id"`
	DomainID          int64      `json:"domainId"`
	Name              string     `json:"name"`
	Vendor            string     `json:"vendor"`
	Failover          Failover   `json:"failover"`
	ActiveApplianceID int64      `json:"activeApplianceId" gorm:"default:null"`
	ConfirmedAt       *time.Time `json:"confirmedAt"`
	ConfirmedBy       *int64     `json:"confirmedBy"`
	RetiredAt         *time.Time `json:"retiredAt"`
	Version           int64      `json:"version"`
	CreatedBy         *int64     `json:"-"`
	UpdatedBy         *int64     `json:"-"`
	CreatedAt         time.Time  `json:"createdAt"`
	UpdatedAt         time.Time  `json:"updatedAt"`
}

// TableName implements gorm's tabler.
func (Cluster) TableName() string { return "firewall_clusters" }

// Cluster modes, from the number of members.
const (
	ModeStandalone    = "standalone"
	ModeActiveStandby = "active-standby"
)

// ClusterFilter selects clusters for a list.
type ClusterFilter struct {
	page.Query

	Keyword  string `form:"keyword"`
	DomainID int64  `form:"domainId"`
}

// ClusterMember is one appliance of a cluster with its policy contexts.
type ClusterMember struct {
	ApplianceID  int64      `json:"applianceId"`
	DeviceID     int64      `json:"deviceId"`
	Name         string     `json:"name"`
	IP           string     `json:"ip"`
	Role         string     `json:"role"`
	ObservedRole string     `json:"observedRole"`
	ObservedAt   *time.Time `json:"observedAt"`
	InstanceIDs  []int64    `json:"instanceIds"`
}

// ClusterView is a cluster with its members and what needs attention.
type ClusterView struct {
	Cluster

	DomainName string          `json:"domainName"`
	Mode       string          `json:"mode"`
	Members    []ClusterMember `json:"members"`
	// Consistent is false for a proven policy difference and nil for insufficient evidence.
	Consistent *bool `json:"consistent"`
	// Issues are plain-language warnings: a reported role that disagrees,
	// two members reporting active, members whose policy differs.
	Issues        []string       `json:"issues"`
	Confirmations []Confirmation `json:"confirmations"`
}

// ClusterUpdate edits a cluster and its default domain for future enrollment.
type ClusterUpdate struct {
	Name     string   `json:"name" binding:"required,max=120"`
	DomainID int64    `json:"domainId" binding:"required,gt=0"`
	Failover Failover `json:"failover" binding:"required,oneof=manual"`
	Version  int64    `json:"version" binding:"required,gt=0"`
}

// MemberInput adds a waiting appliance to a cluster as a standby member.
type MemberInput struct {
	ApplianceID int64 `json:"applianceId" binding:"required,gt=0"`
	Version     int64 `json:"version" binding:"required,gt=0"`
}

// SwitchoverInput makes another member the active one.
type SwitchoverInput struct {
	ActiveApplianceID int64 `json:"activeApplianceId" binding:"required,gt=0"`
	Version           int64 `json:"version" binding:"required,gt=0"`
}

// Clusters returns one page of clusters by name.
func (s *Service) Clusters(ctx context.Context, f ClusterFilter) (page.Result[ClusterView], error) {
	q := s.db.WithContext(ctx).Model(&Cluster{}).Where("retired_at IS NULL")
	if f.Keyword != "" {
		q = q.Where("name ILIKE ?", database.Like(f.Keyword))
	}
	if f.DomainID > 0 {
		q = q.Where("EXISTS (SELECT 1 FROM firewall_instances i WHERE i.cluster_id = firewall_clusters.id AND i.archived_at IS NULL AND i.domain_id = ?)", f.DomainID)
	}
	res, err := database.Paginate[Cluster](q.Order("name, id"), f.Query)
	if err != nil {
		return page.Result[ClusterView]{}, fmt.Errorf("firewall: list clusters: %w", err)
	}
	views := make([]ClusterView, len(res.List))
	for i, c := range res.List {
		if views[i], err = s.clusterView(ctx, c); err != nil {
			return page.Result[ClusterView]{}, err
		}
	}
	return page.Result[ClusterView]{List: views, Count: res.Count, PageIndex: res.PageIndex, PageSize: res.PageSize}, nil
}

// Cluster returns one cluster with its members.
func (s *Service) Cluster(ctx context.Context, id int64) (ClusterView, error) {
	c, err := s.cluster(ctx, s.db, id)
	if err != nil {
		return ClusterView{}, err
	}
	return s.clusterView(ctx, c)
}

func (s *Service) cluster(ctx context.Context, db *gorm.DB, id int64) (Cluster, error) {
	var c Cluster
	if err := db.WithContext(ctx).Take(&c, id).Error; err != nil {
		return Cluster{}, notFound(err, ErrClusterNotFound, "load cluster")
	}
	return c, nil
}

func (s *Service) clusterView(ctx context.Context, c Cluster) (ClusterView, error) {
	v := ClusterView{Cluster: c, Mode: ModeStandalone, Members: []ClusterMember{}, Issues: []string{}}
	if d, err := s.domain(ctx, c.DomainID); err == nil {
		v.DomainName = d.Name
	}
	var members []struct {
		Appliance
		IP string
	}
	if err := s.db.WithContext(ctx).Table("firewall_appliances a").
		Select("a.*, host(d.ip) AS ip").Joins("JOIN devices d ON d.id = a.device_id").
		Where("a.cluster_id = ?", c.ID).Order("a.name, a.id").Scan(&members).Error; err != nil {
		return ClusterView{}, fmt.Errorf("firewall: cluster members %d: %w", c.ID, err)
	}
	var insts []Instance
	if err := s.db.WithContext(ctx).Select("id, device_id, policy_context_id,context,current_snapshot_id,basis_observed_at,last_incomplete_capture_at").
		Where("cluster_id = ? AND archived_at IS NULL", c.ID).Order("id").Find(&insts).Error; err != nil {
		return ClusterView{}, fmt.Errorf("firewall: cluster instances %d: %w", c.ID, err)
	}
	reportsActive := 0
	for _, m := range members {
		cm := ClusterMember{
			ApplianceID: m.ID, DeviceID: m.DeviceID, Name: m.Name, IP: m.IP, Role: designatedRole(c.ActiveApplianceID, m.ID),
			ObservedRole: m.ObservedRole, ObservedAt: m.ObservedAt, InstanceIDs: []int64{},
		}
		if m.ID == c.ActiveApplianceID {
			cm.Role = RoleActive
		}
		for _, i := range insts {
			if i.DeviceID != nil && *i.DeviceID == m.DeviceID {
				cm.InstanceIDs = append(cm.InstanceIDs, i.ID)
			}
		}
		if cm.Role != "" && m.ObservedRole != "" && m.ObservedRole != cm.Role {
			v.Issues = append(v.Issues, fmt.Sprintf("%s 报告为%s，但集群将其作为%s", m.Name, roleLabel(m.ObservedRole), roleLabel(cm.Role)))
		}
		if m.ObservedRole == RoleActive {
			reportsActive++
		}
		v.Members = append(v.Members, cm)
	}
	if len(members) > 1 {
		v.Mode = ModeActiveStandby
	}
	if reportsActive > 1 {
		v.Issues = append(v.Issues, "多台成员同时报告为主，请检查 HA 状态")
	}
	if c.ActiveApplianceID == 0 && c.RetiredAt == nil {
		v.Issues = append(v.Issues, "请确认代表本集群的设备")
	}
	if err := s.db.WithContext(ctx).Where("cluster_id = ?", c.ID).Order("id DESC").Limit(20).Find(&v.Confirmations).Error; err != nil {
		return ClusterView{}, fmt.Errorf("firewall: confirmation history: %w", err)
	}
	consistent, differing, err := s.consistency(ctx, insts, len(members))
	if err != nil {
		return ClusterView{}, err
	}
	v.Consistent = consistent
	if consistent != nil && !*consistent {
		v.Issues = append(v.Issues, "主备配置不一致："+strings.Join(differing, "、"))
	}
	return v, nil
}

// consistency compares the policy of each context across members: equal
// semantic digests mean the same policy. It is nil until every instance
// has a current snapshot, and lists the contexts that differ.
func (s *Service) consistency(ctx context.Context, insts []Instance, members int) (*bool, []string, error) {
	byContext := map[string][]string{}
	var ids, contexts []int64
	for _, i := range insts {
		contexts = append(contexts, i.PolicyContextID)
		if i.CurrentSnapshotID != nil {
			ids = append(ids, *i.CurrentSnapshotID)
		}
	}
	var disputed []int64
	if len(contexts) > 0 {
		if err := s.db.WithContext(ctx).Model(&PolicyContext{}).Where("id IN ? AND needs_review", contexts).Pluck("id", &disputed).Error; err != nil {
			return nil, nil, fmt.Errorf("firewall: context review: %w", err)
		}
	}
	var snaps []Snapshot
	if len(ids) > 0 {
		if err := s.db.WithContext(ctx).Select("id,semantic_digest,parser_version,complete").Where("id IN ?", ids).Find(&snaps).Error; err != nil {
			return nil, nil, fmt.Errorf("firewall: member snapshots: %w", err)
		}
	}
	byID := make(map[int64]Snapshot, len(snaps))
	for _, sn := range snaps {
		byID[sn.ID] = sn
	}
	missing := len(insts) == 0 || members == 0
	for _, i := range insts {
		sn := snapshotFor(i, byID)
		if _, ok := byContext[i.Context]; !ok {
			byContext[i.Context] = nil
		}
		if basisReason(i, sn, slices.Contains(disputed, i.PolicyContextID)) != "" {
			missing = true
			continue
		}
		byContext[i.Context] = append(byContext[i.Context], sn.SemanticDigest)
	}
	var differences []string
	for name, group := range byContext {
		if len(group) != members {
			missing = true
		}
		var first string
		for _, d := range group {
			if d == "" {
				missing = true
				continue
			}
			if first != "" && d != first {
				differences = append(differences, contextLabel(name))
				break
			}
			first = d
		}
	}
	slices.Sort(differences)
	match := len(differences) == 0
	if match && missing {
		return nil, nil, nil
	}
	return &match, differences, nil
}

func designatedRole(active, member int64) string {
	if active == 0 {
		return ""
	}
	if active == member {
		return RoleActive
	}
	return RoleStandby
}

func contextLabel(name string) string {
	if name == "" {
		return "默认上下文"
	}
	return name
}

func roleLabel(role string) string {
	if role == RoleActive {
		return "主"
	}
	return "备"
}

// UpdateCluster edits the cluster name and its enrollment default. Existing contexts retain their domains.
func (s *Service) UpdateCluster(ctx context.Context, actor, id int64, in ClusterUpdate) (ClusterView, error) {
	if _, err := s.domain(ctx, in.DomainID); err != nil {
		return ClusterView{}, err
	}
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		now := s.now()
		res := tx.Model(&Cluster{}).Where("id = ? AND version = ? AND retired_at IS NULL", id, in.Version).Updates(map[string]any{
			"name": strings.TrimSpace(in.Name), "domain_id": in.DomainID, "failover": FailoverManual,
			"version": gorm.Expr("version + 1"), "updated_by": actor, "updated_at": now,
		})
		if res.Error != nil {
			return writeError(res.Error, ErrClusterTaken, nil, "update cluster")
		}
		return database.Affected(res, ErrConflict)
	})
	if err != nil {
		return ClusterView{}, err
	}
	return s.Cluster(ctx, id)
}

// AddMember adds a waiting appliance of the same vendor to a cluster as a
// standby member, with its default policy context.
func (s *Service) AddMember(ctx context.Context, actor, id int64, in MemberInput) (ClusterView, error) {
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var c Cluster
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&c, id).Error; err != nil {
			return notFound(err, ErrClusterNotFound, "load cluster")
		}
		if c.Version != in.Version || c.RetiredAt != nil {
			return ErrConflict
		}
		if err := clusterIdle(tx, c.ID); err != nil {
			return err
		}
		var a Appliance
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&a, in.ApplianceID).Error; err != nil {
			return notFound(err, ErrApplianceNotFound, "load appliance")
		}
		if a.State != ApplianceDiscovered {
			return ErrApplianceState
		}
		if a.Vendor != "" && a.Vendor != c.Vendor {
			return ErrOnboardInput.WithMessage("集群成员必须是同一厂商")
		}
		now := s.now()
		if err := database.Affected(tx.Model(&Appliance{}).Where("id = ? AND version = ?", a.ID, a.Version).Updates(map[string]any{
			"state": ApplianceManaged, "cluster_id": c.ID, "vendor": c.Vendor, "onboarded_at": now, "onboarded_by": actor,
			"version": gorm.Expr("version + 1"), "updated_at": now,
		}), ErrConflict); err != nil {
			return fmt.Errorf("firewall: add member %d: %w", a.ID, err)
		}
		deviceID := a.DeviceID
		inst := Instance{
			DeviceID: &deviceID, ClusterID: &c.ID, DomainID: c.DomainID, Name: a.Name, Vendor: c.Vendor,
			ProtectedZones: []string{}, ProtectedNetworks: []string{}, Version: 1, CreatedBy: &actor, UpdatedBy: &actor,
		}
		if err := insertMember(tx, &inst, 0); err != nil {
			return err
		}
		return bumpCluster(tx, c.ID, c.Version, now)
	})
	if err != nil {
		return ClusterView{}, err
	}
	return s.Cluster(ctx, id)
}

// Switchover makes another member the active one. Analyses and drafts on
// the domain become stale, since the cluster is now represented by another
// configuration.
func (s *Service) Switchover(ctx context.Context, actor, id int64, in SwitchoverInput) (ClusterView, error) {
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var c Cluster
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&c, id).Error; err != nil {
			return notFound(err, ErrClusterNotFound, "lock cluster")
		}
		if c.Version != in.Version || c.RetiredAt != nil {
			return ErrConflict
		}
		if err := clusterIdle(tx, c.ID); err != nil {
			return err
		}
		var a Appliance
		if err := tx.Take(&a, "id = ? AND cluster_id = ?", in.ActiveApplianceID, id).Error; err != nil {
			return notFound(err, ErrOnboardInput.WithMessage("只能切换到本集群的成员"), "load member")
		}
		return s.setActive(ctx, tx, actor, id, in.Version, a.ID)
	})
	if err != nil {
		return ClusterView{}, err
	}
	return s.Cluster(ctx, id)
}

// setActive moves the active member at the cluster's version and makes
// the cluster's contexts newer.
func (s *Service) setActive(ctx context.Context, tx *gorm.DB, actor, id, version, applianceID int64) error {
	now := s.now()
	update := map[string]any{"confirmed_at": now, "confirmed_by": actor, "active_appliance_id": applianceID, "version": gorm.Expr("version + 1"), "updated_at": now}
	if actor > 0 {
		update["updated_by"] = actor
	}
	res := tx.WithContext(ctx).Model(&Cluster{}).Where("id = ? AND version = ?", id, version).Updates(update)
	if res.Error != nil {
		return fmt.Errorf("firewall: switch cluster %d: %w", id, res.Error)
	}
	if res.RowsAffected == 0 {
		if _, err := s.cluster(ctx, tx, id); err != nil {
			return err
		}
		return ErrConflict
	}
	if err := recordConfirmation(tx, Cluster{ID: id, ActiveApplianceID: applianceID, Version: version + 1}, actor, now); err != nil {
		return err
	}
	return bumpInstances(tx, id, now)
}

// bumpCluster makes a cluster and its contexts newer after its membership
// changed.
func bumpCluster(tx *gorm.DB, id, version int64, now time.Time) error {
	if err := database.Affected(tx.Model(&Cluster{}).Where("id = ? AND version = ?", id, version).
		Updates(map[string]any{"version": gorm.Expr("version + 1"), "updated_at": now}), ErrConflict); err != nil {
		return fmt.Errorf("firewall: bump cluster %d: %w", id, err)
	}
	return bumpInstances(tx, id, now)
}

// bumpInstances makes the analyses and drafts based on a cluster's
// contexts stale: their basis records the instance versions.
func bumpInstances(tx *gorm.DB, clusterID int64, now time.Time) error {
	if err := tx.Model(&Instance{}).Where("cluster_id = ? AND archived_at IS NULL", clusterID).
		Updates(map[string]any{"version": gorm.Expr("version + 1"), "updated_at": now}).Error; err != nil {
		return fmt.Errorf("firewall: bump cluster %d instances: %w", clusterID, err)
	}
	return nil
}

// clusterIdle keeps topology changes out of a leased session. The caller
// holds the cluster row lock, paired with writeRole's execution-time read lock.
func clusterIdle(tx *gorm.DB, clusterID int64) error {
	var busy bool
	err := tx.Raw(`SELECT EXISTS(SELECT 1 FROM device_leases l JOIN firewall_appliances a ON l.device_id=a.device_id WHERE a.cluster_id=?)`, clusterID).Scan(&busy).Error
	if err != nil {
		return fmt.Errorf("firewall: member leases: %w", err)
	}
	if busy {
		return ErrBusy
	}
	return nil
}

// activeOnly restricts a query of instances to those that represent their
// domain: offline instances and the contexts of each cluster's active
// appliance. It is the one place that decides which member counts.
func activeOnly(q *gorm.DB) *gorm.DB {
	return q.Where("firewall_instances.archived_at IS NULL").Where(`firewall_instances.cluster_id IS NULL OR firewall_instances.device_id = (
		SELECT a.device_id FROM firewall_clusters c JOIN firewall_appliances a ON a.id = c.active_appliance_id
		WHERE c.id = firewall_instances.cluster_id AND a.cluster_id = c.id AND c.retired_at IS NULL)`)
}

// activeInstances returns the instances that represent a domain, by ID.
func (s *Service) activeInstances(ctx context.Context, domainID int64, columns ...string) ([]Instance, error) {
	q := s.db.WithContext(ctx).Model(&Instance{}).Where("domain_id = ?", domainID)
	if len(columns) > 0 {
		q = q.Select(columns)
	}
	var out []Instance
	if err := activeOnly(q).Order("id").Find(&out).Error; err != nil {
		return nil, fmt.Errorf("firewall: active instances of domain %d: %w", domainID, err)
	}
	return out, nil
}

// isActive reports whether an instance represents its cluster.
func (s *Service) isActive(ctx context.Context, instanceID int64) (bool, error) {
	var n int64
	err := activeOnly(s.db.WithContext(ctx).Model(&Instance{}).Where("id = ?", instanceID)).Count(&n).Error
	if err != nil {
		return false, fmt.Errorf("firewall: active instance %d: %w", instanceID, err)
	}
	return n == 1, nil
}

// observeRole updates device evidence. A role report never chooses the representative.
func (r *Runner) observeRole(ctx context.Context, inst Instance, role string, observed time.Time) {
	if role != RoleActive && role != RoleStandby {
		role = ""
	}
	if inst.DeviceID == nil || inst.ClusterID == nil {
		return
	}
	res := r.svc.db.WithContext(ctx).Model(&Appliance{}).
		Where("device_id = ? AND state = ? AND cluster_id = ? AND (observed_at IS NULL OR observed_at <= ?)", *inst.DeviceID, ApplianceManaged, *inst.ClusterID, observed).
		Where("EXISTS (SELECT 1 FROM firewall_instances i WHERE i.id=? AND i.device_id=firewall_appliances.device_id AND i.archived_at IS NULL)", inst.ID).
		Updates(map[string]any{"observed_role": role, "observed_at": observed})
	if res.Error != nil {
		r.log.WarnContext(ctx, "firewall HA role not recorded", slog.Int64("device_id", *inst.DeviceID), slog.Any("error", res.Error))
	}
}

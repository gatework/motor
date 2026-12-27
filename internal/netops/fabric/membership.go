package fabric

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	sdk "github.com/gatework/fabric"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/page"
)

// Inventory roles that make a device a fabric candidate.
var fabricRoles = map[string]sdk.Role{
	"leaf_switch":   sdk.RoleLeaf,
	"border_switch": sdk.RoleBorder,
	"spine_switch":  sdk.RoleSpine,
}

// RuleInput is one membership rule.
type RuleInput struct {
	FabricID int64  `json:"fabricId" binding:"required,gt=0"`
	Pattern  string `json:"pattern" binding:"required,max=256"`
	Enabled  bool   `json:"enabled"`
}

// RulesInput replaces the rule set at a version.
type RulesInput struct {
	Version int64       `json:"version" binding:"required,gt=0"`
	Rules   []RuleInput `json:"rules" binding:"max=500,dive"`
}

// PreviewInput is a rule set to evaluate without saving.
type PreviewInput struct {
	Rules []RuleInput `json:"rules" binding:"max=500,dive"`
}

// Rules is the rule set as the API shows it.
type Rules struct {
	RuleSet

	Rules []Rule `json:"rules"`
}

// Assignment is what a rule set decides for one candidate device.
type Assignment struct {
	DeviceID        int64        `json:"deviceId"`
	Name            string       `json:"name"`
	IP              string       `json:"ip"`
	Role            string       `json:"role"`
	CurrentFabricID *int64       `json:"currentFabricId"`
	FabricID        *int64       `json:"fabricId"`
	Source          MemberSource `json:"source"`
	Status          MemberStatus `json:"status"`
	Matches         []int64      `json:"matches"`
	Changed         bool         `json:"changed"`
}

// Preview is the effect of a rule set on every candidate device.
type Preview struct {
	Assignments []Assignment         `json:"assignments"`
	Counts      map[MemberStatus]int `json:"counts"`
	Changed     int                  `json:"changed"`
}

// MemberFilter selects members for a list.
type MemberFilter struct {
	page.Query

	Keyword  string       `form:"keyword"`
	FabricID int64        `form:"fabricId"`
	Status   MemberStatus `form:"status"`
	Source   MemberSource `form:"source"`
}

// MemberView is a candidate device with its membership.
type MemberView struct {
	ExecutionOwner string       `json:"execution_owner"`
	Generation     int64        `json:"generation"`
	DeviceID       int64        `json:"deviceId"`
	Name           string       `json:"name"`
	IP             string       `json:"ip"`
	Model          string       `json:"model"`
	Role           string       `json:"role"`
	FabricID       *int64       `json:"fabricId"`
	Source         MemberSource `json:"source"`
	Status         MemberStatus `json:"status"`
	RuleVersion    int64        `json:"ruleVersion"`
	Version        int64        `json:"version"`
}

// MemberInput sets a device's membership. Source auto returns the device to
// the rules; manual pins FabricID, where nil excludes the device.
type MemberInput struct {
	ExecutionOwner string       `json:"execution_owner" binding:"omitempty,oneof=unassigned motor cli"`
	Version        int64        `json:"version"`
	Source         MemberSource `json:"source" binding:"required,oneof=auto manual"`
	FabricID       *int64       `json:"fabricId" binding:"omitempty,gt=0"`
}

// compiledRule is a rule ready to match.
type compiledRule struct {
	fabricID int64
	re       *regexp.Regexp
}

// Rules returns the saved rule set.
func (s *Service) Rules(ctx context.Context) (Rules, error) {
	db := s.db.WithContext(ctx)
	var out Rules
	if err := db.Take(&out.RuleSet, 1).Error; err != nil {
		return Rules{}, fmt.Errorf("fabric: rule set: %w", err)
	}
	if err := db.Order("position").Find(&out.Rules).Error; err != nil {
		return Rules{}, fmt.Errorf("fabric: rules: %w", err)
	}
	if out.Rules == nil {
		out.Rules = []Rule{}
	}
	return out, nil
}

// PreviewRules evaluates a rule set against every candidate device.
// Manual memberships are shown unchanged.
func (s *Service) PreviewRules(ctx context.Context, in PreviewInput) (Preview, error) {
	compiled, err := s.compile(ctx, in.Rules)
	if err != nil {
		return Preview{}, err
	}
	candidates, current, err := s.candidates(ctx)
	if err != nil {
		return Preview{}, err
	}
	out := Preview{Assignments: make([]Assignment, 0, len(candidates)), Counts: map[MemberStatus]int{}}
	for _, d := range candidates {
		a := Assignment{DeviceID: d.ID, Name: d.Name, IP: d.IP, Role: d.Role, Source: SourceAuto, Matches: []int64{}}
		cur, ok := current[d.ID]
		if ok {
			a.CurrentFabricID = cur.FabricID
		}
		if ok && cur.Source == SourceManual {
			a.FabricID, a.Source, a.Status = cur.FabricID, SourceManual, StatusManual
		} else {
			a.FabricID, a.Status, a.Matches = match(compiled, d.Name)
			a.Changed = !ok || !sameID(cur.FabricID, a.FabricID) || cur.Status != a.Status
		}
		out.Counts[a.Status]++
		if a.Changed {
			out.Changed++
		}
		out.Assignments = append(out.Assignments, a)
	}
	return out, nil
}

// SaveRules replaces the rule set at its version and applies it.
func (s *Service) SaveRules(ctx context.Context, actor int64, in RulesInput) (Rules, error) {
	if _, err := s.compile(ctx, in.Rules); err != nil {
		return Rules{}, err
	}
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		res := tx.Model(&RuleSet{}).Where("id = 1 AND version = ?", in.Version).Updates(map[string]any{
			"version": gorm.Expr("version + 1"), "updated_by": actor, "updated_at": s.now(),
		})
		if err := database.Affected(res, ErrRulesConflict); err != nil {
			return err
		}
		if err := tx.Where("true").Delete(&Rule{}).Error; err != nil {
			return fmt.Errorf("fabric: clear rules: %w", err)
		}
		if len(in.Rules) == 0 {
			return nil
		}
		rows := make([]Rule, 0, len(in.Rules))
		for i, r := range in.Rules {
			rows = append(rows, Rule{FabricID: r.FabricID, Pattern: strings.TrimSpace(r.Pattern), Position: i + 1, Enabled: r.Enabled})
		}
		if err := tx.Create(&rows).Error; err != nil {
			if database.IsForeignKey(err) {
				return ErrNotFound
			}
			return fmt.Errorf("fabric: insert rules: %w", err)
		}
		return nil
	})
	if err != nil {
		return Rules{}, err
	}
	if err := s.ApplyRules(ctx); err != nil {
		return Rules{}, err
	}
	return s.Rules(ctx)
}

// ApplyRules brings every automatic membership in line with the saved
// rules and drops automatic rows of devices that lost their fabric role.
func (s *Service) ApplyRules(ctx context.Context) error {
	saved, err := s.Rules(ctx)
	if err != nil {
		return err
	}
	compiled := make([]compiledRule, 0, len(saved.Rules))
	for _, r := range saved.Rules {
		if r.Enabled {
			re, err := regexp.Compile("(?i)" + r.Pattern)
			if err != nil {
				continue // saved rules were validated; a newer regexp engine is not a reason to stop
			}
			compiled = append(compiled, compiledRule{fabricID: r.FabricID, re: re})
		}
	}
	candidates, current, err := s.candidates(ctx)
	if err != nil {
		return err
	}
	seen := map[int64]bool{}
	for _, d := range candidates {
		seen[d.ID] = true
		cur, ok := current[d.ID]
		if ok && cur.Source == SourceManual {
			continue
		}
		fabricID, status, _ := match(compiled, d.Name)
		if ok && sameID(cur.FabricID, fabricID) && cur.Status == status && cur.RuleVersion == saved.Version {
			continue
		}
		if err := s.upsertAuto(ctx, d.ID, fabricID, status, saved.Version); err != nil {
			return err
		}
	}
	for id, m := range current {
		if !seen[id] && m.Source == SourceAuto {
			if err := s.db.WithContext(ctx).Where("device_id = ? AND source = ?", id, SourceAuto).Delete(&Member{}).Error; err != nil {
				return fmt.Errorf("fabric: drop member %d: %w", id, err)
			}
		}
	}
	return nil
}

// Members returns one page of candidate devices with their membership.
func (s *Service) Members(ctx context.Context, f MemberFilter) (page.Result[MemberView], error) {
	q := s.db.WithContext(ctx).Model(&Member{})
	if f.FabricID > 0 {
		q = q.Where("fabric_id = ?", f.FabricID)
	}
	if f.Status != "" {
		q = q.Where("status = ?", f.Status)
	}
	if f.Source != "" {
		q = q.Where("source = ?", f.Source)
	}
	var rows []Member
	if err := q.Find(&rows).Error; err != nil {
		return page.Result[MemberView]{}, fmt.Errorf("fabric: list members: %w", err)
	}
	ids := make([]int64, 0, len(rows))
	for _, m := range rows {
		ids = append(ids, m.DeviceID)
	}
	devices, err := s.inventory.Lookup(ctx, ids)
	if err != nil {
		return page.Result[MemberView]{}, fmt.Errorf("fabric: %w", err)
	}
	keyword := strings.ToLower(strings.TrimSpace(f.Keyword))
	views := make([]MemberView, 0, len(rows))
	for _, m := range rows {
		d, ok := devices[m.DeviceID]
		if !ok || (keyword != "" && !strings.Contains(strings.ToLower(d.Name+" "+d.IP), keyword)) {
			continue
		}
		views = append(views, memberView(d, m))
	}
	slices.SortFunc(views, func(a, b MemberView) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.IP, b.IP)) })
	return page.Slice(views, f.Query), nil
}

// SetMember pins or releases one device's membership at its version (0
// when the device has no membership row yet).
func (s *Service) SetMember(ctx context.Context, actor, deviceID int64, in MemberInput) (MemberView, error) {
	devices, err := s.inventory.Lookup(ctx, []int64{deviceID})
	if err != nil {
		return MemberView{}, fmt.Errorf("fabric: %w", err)
	}
	d, ok := devices[deviceID]
	if !ok {
		return MemberView{}, ErrDeviceNotFound
	}
	if _, ok := fabricRoles[d.Role]; !ok {
		return MemberView{}, ErrMemberRole
	}
	m := Member{DeviceID: deviceID, Source: in.Source, FabricID: in.FabricID, Status: StatusManual, UpdatedBy: &actor, UpdatedAt: s.now()}
	m.ExecutionOwner = "unassigned"
	switch in.ExecutionOwner {
	case "", "unassigned":
	case "motor", "cli":
		if in.Source != SourceManual || in.FabricID == nil || actor <= 0 || d.IdentityConflict || d.IdentityGeneration <= 0 {
			return MemberView{}, ErrMemberConflict
		}
		m.ExecutionOwner, m.OwnerIdentityGeneration = in.ExecutionOwner, d.IdentityGeneration
	default:
		return MemberView{}, ErrMemberConflict
	}
	if in.Source == SourceAuto {
		saved, err := s.Rules(ctx)
		if err != nil {
			return MemberView{}, err
		}
		compiled, err := s.compile(ctx, ruleInputs(saved.Rules))
		if err != nil {
			return MemberView{}, err
		}
		m.FabricID, m.Status, _ = match(compiled, d.Name)
		m.RuleVersion = saved.Version
	}
	if err := s.writeMember(ctx, m, in.Version); err != nil {
		return MemberView{}, err
	}
	var saved Member
	if err := s.db.WithContext(ctx).Take(&saved, "device_id = ?", deviceID).Error; err != nil {
		return MemberView{}, fmt.Errorf("fabric: reload member %d: %w", deviceID, err)
	}
	return memberView(d, saved), nil
}

func (s *Service) writeMember(ctx context.Context, m Member, version int64) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// Lock in the same order as write intent. Releasing ownership while
		// a session is active or quarantined would permit two controllers.
		var current device.Device
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&current, m.DeviceID).Error; err != nil {
			return fmt.Errorf("fabric: lock member device: %w", err)
		}
		if m.ExecutionOwner != "unassigned" && (current.IdentityConflict || current.IdentityGeneration != m.OwnerIdentityGeneration) {
			return ErrMemberConflict
		}
		var leases int64
		if err := tx.Model(&access.Lease{}).Where("device_id = ?", m.DeviceID).Count(&leases).Error; err != nil {
			return fmt.Errorf("fabric: check member lease: %w", err)
		}
		if leases != 0 {
			return ErrMemberConflict
		}
		return persistMember(tx, m, version)
	})
}

func persistMember(db *gorm.DB, m Member, version int64) error {
	var res *gorm.DB
	if version == 0 {
		m.Version = 1
		res = db.Clauses(clause.OnConflict{DoNothing: true}).Create(&m)
	} else {
		res = db.Model(&Member{}).Where("device_id = ? AND version = ?", m.DeviceID, version).Updates(map[string]any{
			"execution_owner": m.ExecutionOwner, "owner_identity_generation": m.OwnerIdentityGeneration,
			"fabric_id": m.FabricID, "source": m.Source, "status": m.Status, "rule_version": m.RuleVersion,
			"version": gorm.Expr("version + 1"), "updated_by": m.UpdatedBy, "updated_at": m.UpdatedAt,
		})
	}
	if res.Error != nil {
		if database.IsForeignKey(res.Error) {
			return ErrNotFound
		}
		return fmt.Errorf("fabric: set member %d: %w", m.DeviceID, res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrMemberConflict
	}
	return nil
}

// upsertAuto writes an automatic membership, never overwriting a manual
// one an operator set in the meantime.
func (s *Service) upsertAuto(ctx context.Context, deviceID int64, fabricID *int64, status MemberStatus, ruleVersion int64) error {
	m := Member{DeviceID: deviceID, FabricID: fabricID, Source: SourceAuto, Status: status, RuleVersion: ruleVersion, Version: 1, UpdatedAt: s.now()}
	err := s.db.WithContext(ctx).Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "device_id"}},
		DoUpdates: append(clause.AssignmentColumns([]string{"fabric_id", "status", "rule_version", "updated_at"}),
			clause.Assignment{Column: clause.Column{Name: "version"}, Value: gorm.Expr("fabric_members.version + 1")}),
		Where: clause.Where{Exprs: []clause.Expression{clause.Eq{Column: "fabric_members.source", Value: SourceAuto}}},
	}).Create(&m).Error
	if err != nil {
		return fmt.Errorf("fabric: apply member %d: %w", deviceID, err)
	}
	return nil
}

// compile validates rules: known fabrics and valid expressions.
func (s *Service) compile(ctx context.Context, rules []RuleInput) ([]compiledRule, error) {
	ids := map[int64]bool{}
	out := make([]compiledRule, 0, len(rules))
	for i, r := range rules {
		re, err := regexp.Compile("(?i)" + strings.TrimSpace(r.Pattern))
		if err != nil || strings.TrimSpace(r.Pattern) == "" {
			return nil, ErrRuleInvalid.WithMessage(fmt.Sprintf("第 %d 条规则的表达式无效", i+1))
		}
		ids[r.FabricID] = true
		if r.Enabled {
			out = append(out, compiledRule{fabricID: r.FabricID, re: re})
		}
	}
	if len(ids) > 0 {
		var n int64
		if err := s.db.WithContext(ctx).Model(&Fabric{}).Where("id IN ?", slices.Collect(maps.Keys(ids))).Count(&n).Error; err != nil {
			return nil, fmt.Errorf("fabric: check rule fabrics: %w", err)
		}
		if int(n) != len(ids) {
			return nil, ErrRuleInvalid.WithMessage("规则引用了不存在的 Fabric")
		}
	}
	return out, nil
}

// candidates returns the inventory's fabric-role devices and every
// membership row, keyed by device.
func (s *Service) candidates(ctx context.Context) ([]device.Device, map[int64]Member, error) {
	all, err := s.inventory.All(ctx, device.Filter{})
	if err != nil {
		return nil, nil, fmt.Errorf("fabric: %w", err)
	}
	out := slices.DeleteFunc(all, func(d device.Device) bool { _, ok := fabricRoles[d.Role]; return !ok })
	sortDevices(out)
	var rows []Member
	if err := s.db.WithContext(ctx).Find(&rows).Error; err != nil {
		return nil, nil, fmt.Errorf("fabric: load members: %w", err)
	}
	current := make(map[int64]Member, len(rows))
	for _, m := range rows {
		current[m.DeviceID] = m
	}
	return out, current, nil
}

// match returns the fabric the rules give name: one fabric is a match,
// several a conflict, none unmatched.
func match(rules []compiledRule, name string) (*int64, MemberStatus, []int64) {
	var hits []int64
	for _, r := range rules {
		if r.re.MatchString(name) && !slices.Contains(hits, r.fabricID) {
			hits = append(hits, r.fabricID)
		}
	}
	switch len(hits) {
	case 0:
		return nil, StatusUnmatched, []int64{}
	case 1:
		id := hits[0]
		return &id, StatusMatched, hits
	}
	return nil, StatusConflict, hits
}

func memberView(d device.Device, m Member) MemberView {
	owner := m.ExecutionOwner
	if d.IdentityConflict || m.OwnerIdentityGeneration != d.IdentityGeneration {
		owner = "unassigned"
	}
	return MemberView{
		ExecutionOwner: owner,
		DeviceID:       d.ID, Name: d.Name, IP: d.IP, Model: d.Model, Role: roleName(d), Generation: m.Generation,
		FabricID: m.FabricID, Source: m.Source, Status: m.Status, RuleVersion: m.RuleVersion, Version: m.Version,
	}
}

func ruleInputs(rules []Rule) []RuleInput {
	out := make([]RuleInput, 0, len(rules))
	for _, r := range rules {
		out = append(out, RuleInput{FabricID: r.FabricID, Pattern: r.Pattern, Enabled: r.Enabled})
	}
	return out
}

// roleOf maps the inventory classification to a fabric role; any other
// device is unassigned.
func roleOf(d device.Device) sdk.Role {
	return fabricRoles[d.Role]
}

// roleName is the fabric role as the API shows it: leaf, border, spine or
// other.
func roleName(d device.Device) string {
	if r := roleOf(d); r != sdk.RoleUnset {
		return r.String()
	}
	return "other"
}

func sortDevices(ds []device.Device) {
	slices.SortFunc(ds, func(a, b device.Device) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID)) })
}

func sameID(a, b *int64) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && *a == *b)
}

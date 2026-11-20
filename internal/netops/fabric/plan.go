package fabric

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"

	vxlan "github.com/gatework/go-vxlan"
	vchange "github.com/gatework/go-vxlan/change"
	vfabric "github.com/gatework/go-vxlan/fabric"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/device"
)

// planItem is the item ID of the single change in a stored execution plan.
const planItem = "change"

// Candidate groups.
const (
	groupReady     = "ready"
	groupUnchanged = "unchanged"
	groupBlocked   = "blocked"
)

// ChangeSpec describes an increment: the standard leaf whose configuration
// defines the business values, the go-vxlan kind, the VNI and, for ACLs,
// the direction. Omitted targets mean every other leaf; an explicit empty
// list is rejected.
type ChangeSpec struct {
	SourceDeviceID  int64   `json:"sourceDeviceId" binding:"required,gt=0"`
	Kind            string  `json:"kind" binding:"required,oneof=svi_gateway_add vlan_vni_add svi_acl"`
	VNI             int     `json:"vni" binding:"required,min=1,max=16777215"`
	Direction       string  `json:"direction" binding:"omitempty,oneof=in out"`
	TargetDeviceIDs []int64 `json:"targetDeviceIds" binding:"omitempty,max=500,dive,gt=0"`
}

// Candidate is one target device and whether the change applies to it.
type Candidate struct {
	DeviceID int64    `json:"deviceId"`
	Name     string   `json:"name"`
	IP       string   `json:"ip"`
	Role     string   `json:"role"`
	VLAN     *int     `json:"vlan"`
	Reason   string   `json:"reason,omitempty"`
	Commands []string `json:"commands,omitempty"`

	group string
	plan  *plannedTarget
}

// Candidates sorts the targets: ready to change, already consistent, and
// blocked with a reason.
type Candidates struct {
	Ready     []Candidate `json:"ready"`
	Unchanged []Candidate `json:"unchanged"`
	Blocked   []Candidate `json:"blocked"`
}

// plannedTarget is a ready target with its bound execution plan.
type plannedTarget struct {
	device      device.Device
	profile     string
	vlan        int
	plan        []byte
	planSHA256  string
	fingerprint string
	commands    []string
	rollback    []string
}

// source holds the business values read from the standard leaf.
type source struct {
	vrf, address string
	acl          string
	entries      []vfabric.ACLEntry
	groups       map[string][]string
}

// ChangeCandidates classifies the targets of an increment against their
// current evidence. It creates nothing.
func (s *Service) ChangeCandidates(ctx context.Context, fabricID int64, spec ChangeSpec) (Candidates, error) {
	list, err := s.plan(ctx, fabricID, spec)
	if err != nil {
		return Candidates{}, err
	}
	out := Candidates{Ready: []Candidate{}, Unchanged: []Candidate{}, Blocked: []Candidate{}}
	for _, c := range list {
		switch c.group {
		case groupReady:
			out.Ready = append(out.Ready, c)
		case groupUnchanged:
			out.Unchanged = append(out.Unchanged, c)
		default:
			out.Blocked = append(out.Blocked, c)
		}
	}
	return out, nil
}

// plan derives the change for every target, in request order.
func (s *Service) plan(ctx context.Context, fabricID int64, spec ChangeSpec) ([]Candidate, error) {
	if spec.TargetDeviceIDs != nil && len(spec.TargetDeviceIDs) == 0 {
		return nil, ErrTargets.WithMessage("目标设备列表不能为空")
	}
	if (spec.Kind == string(vchange.KindSVIACL)) != (spec.Direction != "") {
		return nil, ErrTargets.WithMessage("ACL 变更必须且只有 ACL 变更可以指定方向")
	}
	m, err := s.loadModel(ctx, fabricID, string(vfabric.DimConfiguration))
	if err != nil {
		return nil, err
	}
	byID := map[int64]device.Device{}
	for _, d := range m.devices {
		byID[d.ID] = d
	}
	src, ok := byID[spec.SourceDeviceID]
	if !ok || roleOf(src) != vfabric.RoleLeaf {
		return nil, ErrSource.WithMessage("标准设备必须是本 Fabric 的 Leaf")
	}
	_, srcCfg, err := configuration(m.obs[src.ID][string(vfabric.DimConfiguration)], m.fabric, s.now())
	if err != nil {
		return nil, ErrSource.WithMessage("标准设备没有完整且最新的配置证据，请先采集")
	}
	values, err := deriveSource(srcCfg, spec)
	if err != nil {
		return nil, err
	}
	ids := spec.TargetDeviceIDs
	if ids == nil {
		for _, d := range m.devices {
			if d.ID != src.ID && roleOf(d) == vfabric.RoleLeaf {
				ids = append(ids, d.ID)
			}
		}
	}
	if len(ids) > s.cfg.MaxChangeTargets {
		return nil, ErrTargets.WithMessage(fmt.Sprintf("一次最多变更 %d 台设备", s.cfg.MaxChangeTargets))
	}
	var out []Candidate
	seen := map[int64]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, s.candidate(ctx, m, byID, id, spec, values))
	}
	return out, nil
}

// candidate classifies one target.
func (s *Service) candidate(ctx context.Context, m model, byID map[int64]device.Device, id int64, spec ChangeSpec, src source) Candidate {
	d, ok := byID[id]
	c := Candidate{DeviceID: id, Name: d.Name, IP: d.IP, Role: roleName(d), group: groupBlocked}
	switch {
	case !ok:
		c.Reason = "not_member"
		return c
	case id == spec.SourceDeviceID:
		c.Reason = "source_device"
		return c
	case roleOf(d) != vfabric.RoleLeaf:
		c.Reason = "not_leaf"
		return c
	}
	record, cfg, err := configuration(m.obs[id][string(vfabric.DimConfiguration)], m.fabric, s.now())
	if err != nil {
		c.Reason = "evidence_unavailable"
		return c
	}
	change, vlan, reason := targetChange(cfg, spec, src)
	if vlan > 0 {
		c.VLAN = &vlan
	}
	switch {
	case change == nil:
		c.Reason = reason
		return c
	case change.Satisfied(cfg) == nil:
		c.group, c.Reason = groupUnchanged, "already_consistent"
		return c
	case change.Validate() != nil:
		c.Reason = "change_invalid"
		return c
	case change.Eligible(cfg) != nil:
		c.Reason = ineligibleReason(cfg, spec, src, vlan)
		return c
	}
	resolved, err := s.resolver.Resolve(ctx, id, access.ModeWrite)
	switch {
	case err != nil:
		c.Reason = "device_not_ready"
		return c
	case resolved.Profile != platformNXOS:
		c.Reason = "unsupported_platform"
		return c
	}
	p, err := bindPlan(d, resolved.Profile, vlan, record, change)
	if err != nil {
		c.Reason = "plan_invalid"
		return c
	}
	c.group, c.Commands, c.plan = groupReady, p.commands, &p
	return c
}

// deriveSource reads the business values of the VNI on the standard leaf.
func deriveSource(cfg *vfabric.Configuration, spec ChangeSpec) (source, error) {
	vlans := cfg.VLANsForVNI(spec.VNI)
	if len(vlans) != 1 {
		return source{}, ErrSource.WithMessage("标准设备上该 VNI 没有唯一的 VLAN 映射")
	}
	svi, ok := cfg.Interfaces[sviName(vlans[0])]
	if !ok {
		return source{}, ErrSource.WithMessage("标准设备上该 VNI 没有 SVI")
	}
	if spec.Kind != string(vchange.KindSVIACL) {
		if svi.VRF == "" || len(svi.Addresses) != 1 {
			return source{}, ErrSource.WithMessage("标准设备的 SVI 没有唯一的 VRF 网关地址")
		}
		return source{vrf: svi.VRF, address: svi.Addresses[0]}, nil
	}
	name := svi.ACLBindings[spec.Direction]
	if name == "" {
		return source{}, ErrSource.WithMessage("标准设备的 SVI 在该方向没有绑定 ACL")
	}
	policy, defined := cfg.ResolveACL(name)
	if !defined || policy == nil {
		return source{}, ErrSource.WithMessage("标准设备的 ACL 规则或依赖无法验证")
	}
	return source{acl: name, entries: slices.Clone(cfg.ACLs[name]), groups: policy.AddressGroups}, nil
}

// targetChange builds the typed change for one target configuration, or
// returns why none can be built.
func targetChange(cfg *vfabric.Configuration, spec ChangeSpec, src source) (vchange.Change, int, string) {
	vlans := cfg.VLANsForVNI(spec.VNI)
	if len(vlans) > 1 {
		return nil, 0, "vlan_mapping_ambiguous"
	}
	if len(vlans) == 0 && spec.Kind != string(vchange.KindVLANVNI) {
		return nil, 0, "vlan_mapping_missing"
	}
	switch spec.Kind {
	case string(vchange.KindSVIGateway):
		return vchange.SVIGateway{VLAN: vlans[0], VNI: spec.VNI, VRF: src.vrf, Address: src.address}, vlans[0], ""
	case string(vchange.KindSVIACL):
		return vchange.SVIACL{
			VLAN: vlans[0], VNI: spec.VNI, ACL: src.acl, Direction: spec.Direction,
			Entries: src.entries, AddressGroups: src.groups, CreateACL: false,
		}, vlans[0], ""
	case string(vchange.KindVLANVNI):
		if len(vlans) == 1 {
			return vchange.VLANVNI{VLAN: vlans[0], VNI: spec.VNI, VRF: src.vrf, Address: src.address}, vlans[0], ""
		}
		var hits []int
		for key, mapped := range cfg.VLANVNIs {
			vlan, err := strconv.Atoi(key)
			svi, ok := cfg.Interfaces[sviName(vlan)]
			if err == nil && mapped == nil && ok && svi.VRF == src.vrf && slices.Equal(svi.Addresses, []string{src.address}) {
				hits = append(hits, vlan)
			}
		}
		if len(hits) != 1 {
			return nil, 0, "no_unique_vlan_with_gateway"
		}
		return vchange.VLANVNI{VLAN: hits[0], VNI: spec.VNI, VRF: src.vrf, Address: src.address}, hits[0], ""
	}
	return nil, 0, "kind_unsupported"
}

// ineligibleReason explains the most likely reason go-vxlan refused the
// change, for the operator.
func ineligibleReason(cfg *vfabric.Configuration, spec ChangeSpec, src source, vlan int) string {
	svi, ok := cfg.Interfaces[sviName(vlan)]
	switch {
	case !ok:
		return "svi_missing"
	case spec.Kind == string(vchange.KindSVIACL):
		if bound := svi.ACLBindings[spec.Direction]; bound != "" && bound != src.acl {
			return "acl_bound_differently"
		}
		if _, defined := cfg.ACLs[src.acl]; !defined {
			return "acl_missing"
		}
		return "acl_differs"
	case svi.VRF != src.vrf:
		return "vrf_differs"
	case len(svi.Addresses) > 0 && !slices.Equal(svi.Addresses, []string{src.address}):
		return "gateway_conflict"
	}
	return "ineligible"
}

// bindPlan binds a change to the target and its configuration fingerprint
// as a go-vxlan execution plan, and validates it the way execution will.
func bindPlan(d device.Device, profile string, vlan int, record vxlan.Record, c vchange.Change) (plannedTarget, error) {
	fingerprint, err := vxlan.Fingerprint(record)
	if err != nil {
		return plannedTarget{}, fmt.Errorf("fabric: fingerprint %d: %w", d.ID, err)
	}
	rec, err := vchange.Record(c)
	if err != nil {
		return plannedTarget{}, fmt.Errorf("fabric: encode change: %w", err)
	}
	script, err := c.Render()
	if err != nil {
		return plannedTarget{}, fmt.Errorf("fabric: render change: %w", err)
	}
	item := vxlan.Record{
		"schema_version": 1, "platform": platformNXOS,
		"device":                 vxlan.Record{"host": hostOf(d), "name": d.Name},
		"expected_config_sha256": fingerprint, "change": rec,
		"commands": script.Commands, "rollback": script.Rollback,
	}
	body, err := json.Marshal(vxlan.Record{"schema_version": 2, "platform": platformNXOS, "changes": vxlan.Record{planItem: item}})
	if err != nil {
		return plannedTarget{}, fmt.Errorf("fabric: encode plan: %w", err)
	}
	plan, err := vchange.NewExecutionPlan(body, planItem)
	if err != nil {
		return plannedTarget{}, fmt.Errorf("fabric: bind plan: %w", err)
	}
	sum := sha256.Sum256(body)
	return plannedTarget{
		device: d, profile: profile, vlan: vlan, plan: body, planSHA256: hex.EncodeToString(sum[:]),
		fingerprint: fingerprint, commands: plan.Commands(), rollback: plan.Rollback(),
	}, nil
}

func sviName(vlan int) string { return "Vlan" + strconv.Itoa(vlan) }

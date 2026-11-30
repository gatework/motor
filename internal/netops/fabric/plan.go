package fabric

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"time"

	sdk "github.com/gatework/fabric"
	fabricdevice "github.com/gatework/fabric/device"
	fabricplan "github.com/gatework/fabric/plan"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/change"
	netdevice "github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/device"
)

const (
	kindSVIGateway = "svi_gateway_add"
	kindVLANVNI    = "vlan_vni_add"
	kindSVIACL     = "svi_acl"
)

// Candidate groups.
const (
	groupReady     = "ready"
	groupUnchanged = "unchanged"
	groupBlocked   = "blocked"
)

// ChangeSpec describes an increment: the standard leaf whose configuration
// defines the business values, the kind, the VNI and, for ACLs,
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
	vrf     string
	address netip.Prefix
}

// targetPlan classifies a target and describes the specific SDK operations.
type targetPlan struct {
	vlan   sdk.VLAN
	ops    []fabricplan.Op
	group  string
	reason string
}

// ChangeCapability states whether a change kind can be verified by the current SDK.
type ChangeCapability struct {
	Kind      string `json:"kind"`
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
}

const aclVerificationUnsupported = "acl_verification_unsupported"

func changeCapabilities() []ChangeCapability {
	return []ChangeCapability{
		{Kind: kindVLANVNI, Available: true},
		{Kind: kindSVIGateway, Available: true},
		{Kind: kindSVIACL, Reason: aclVerificationUnsupported},
	}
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
	if (spec.Kind == kindSVIACL) != (spec.Direction != "") {
		return nil, ErrTargets.WithMessage("ACL 变更必须且只有 ACL 变更可以指定方向")
	}
	m, err := s.loadModel(ctx, fabricID, string(fabricdevice.DimConfig))
	if err != nil {
		return nil, err
	}
	byID := map[int64]device.Device{}
	for _, d := range m.devices {
		byID[d.ID] = d
	}
	src, ok := byID[spec.SourceDeviceID]
	if !ok || roleOf(src) != sdk.RoleLeaf {
		return nil, ErrSource.WithMessage("标准设备必须是本 Fabric 的 Leaf")
	}
	srcCfg, err := configuration(m.obs[src.ID][string(fabricdevice.DimConfig)], m.fabric, s.now())
	if err != nil {
		return nil, ErrSource.WithMessage("标准设备没有完整且最新的配置证据，请先采集")
	}
	var values source
	if spec.Kind != kindSVIACL {
		values, err = deriveSource(srcCfg, sdk.VNI(spec.VNI))
		if err != nil {
			return nil, err
		}
	}
	ids := spec.TargetDeviceIDs
	if ids == nil {
		for _, d := range m.devices {
			if d.ID != src.ID && roleOf(d) == sdk.RoleLeaf {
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
	case roleOf(d) != sdk.RoleLeaf:
		c.Reason = "not_leaf"
		return c
	}
	cfg, err := configuration(m.obs[id][string(fabricdevice.DimConfig)], m.fabric, s.now())
	if err != nil {
		c.Reason = "evidence_unavailable"
		return c
	}
	target := targetChange(cfg, spec, src)
	if target.vlan > 0 {
		vlan := int(target.vlan)
		c.VLAN = &vlan
	}
	if target.group != groupReady {
		c.group, c.Reason = target.group, target.reason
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
	p, err := bindPlan(d, resolved.Profile, int(target.vlan), cfg, target.ops, s.now())
	if err != nil {
		c.Reason = "plan_invalid"
		return c
	}
	c.group, c.Commands, c.plan = groupReady, p.commands, &p
	return c
}

// deriveSource reads the business values of the VNI on the standard leaf.
func deriveSource(cfg *fabricdevice.Config, vni sdk.VNI) (source, error) {
	vlans := vlansForVNI(cfg, vni)
	if len(vlans) != 1 {
		return source{}, ErrSource.WithMessage("标准设备上该 VNI 没有唯一的 VLAN 映射")
	}
	svi, ok := cfg.Interfaces[vlans[0].SVI()]
	if !ok {
		return source{}, ErrSource.WithMessage("标准设备上该 VNI 没有 SVI")
	}
	addr, found := svi.Primary()
	if !found || !addr.Addr().Is4() || svi.VRF == "" || len(svi.Addresses) != 1 || len(svi.Secondary) != 0 {
		return source{}, ErrSource.WithMessage("标准设备的 SVI 没有唯一的 VRF 网关地址")
	}
	return source{vrf: svi.VRF, address: addr}, nil
}

func vlansForVNI(cfg *fabricdevice.Config, vni sdk.VNI) []sdk.VLAN {
	var found []sdk.VLAN
	for vlan, def := range cfg.VLANs {
		if def.VNI == vni {
			found = append(found, vlan)
		}
	}
	return found
}

// targetChange only adds a missing gateway or maps the VLAN already hosting
// that gateway. It never replaces existing addresses or renumbers a VLAN.
func targetChange(cfg *fabricdevice.Config, spec ChangeSpec, src source) targetPlan {
	if spec.Kind == kindSVIACL {
		// The SDK counts ACL entries without representing their rules and
		// dependencies, so an identical ACL cannot be proven.
		return blockedPlan(0, aclVerificationUnsupported)
	}
	vni := sdk.VNI(spec.VNI)
	if !vni.Valid() {
		return blockedPlan(0, "change_invalid")
	}
	vlans := vlansForVNI(cfg, vni)
	if len(vlans) > 1 {
		return blockedPlan(0, "vlan_mapping_ambiguous")
	}
	switch spec.Kind {
	case kindSVIGateway:
		if len(vlans) == 0 {
			return blockedPlan(0, "vlan_mapping_missing")
		}
		return gatewayChange(cfg, vlans[0], src)
	case kindVLANVNI:
		return mappingChange(cfg, vlans, vni, src)
	default:
		return blockedPlan(0, "kind_unsupported")
	}
}

func gatewayChange(cfg *fabricdevice.Config, vlan sdk.VLAN, src source) targetPlan {
	svi, ok := cfg.Interfaces[vlan.SVI()]
	if !ok {
		return blockedPlan(vlan, "svi_missing")
	}
	if reason := gatewayContext(svi, src); reason != "" {
		return blockedPlan(vlan, reason)
	}
	if len(svi.Addresses) != 0 {
		return targetPlan{vlan: vlan, group: groupUnchanged, reason: "already_consistent"}
	}
	have := fabricplan.SVI{Admin: svi.Admin, MTU: svi.MTU, VRF: svi.VRF, Anycast: svi.Anycast, IPForward: svi.IPForward, ACLIn: svi.ACLIn}
	want := have
	want.Address = src.address
	ops := []fabricplan.Op{fabricplan.SVIOp{VLAN: vlan, Have: &have, Want: &want}}
	return safeTarget(cfg, vlan, ops)
}

func mappingChange(cfg *fabricdevice.Config, mapped []sdk.VLAN, vni sdk.VNI, src source) targetPlan {
	if len(mapped) == 1 {
		vlan := mapped[0]
		if reason := gatewayContext(cfg.Interfaces[vlan.SVI()], src); reason != "" {
			return blockedPlan(vlan, reason)
		}
		if !slices.Equal(cfg.Interfaces[vlan.SVI()].Addresses, []netip.Prefix{src.address}) {
			return blockedPlan(vlan, "gateway_conflict")
		}
		return targetPlan{vlan: vlan, group: groupUnchanged, reason: "already_consistent"}
	}
	var candidates []sdk.VLAN
	for vlan, have := range cfg.VLANs {
		svi := cfg.Interfaces[vlan.SVI()]
		if have.VNI == 0 && gatewayContext(svi, src) == "" && slices.Equal(svi.Addresses, []netip.Prefix{src.address}) {
			candidates = append(candidates, vlan)
		}
	}
	if len(candidates) != 1 {
		return blockedPlan(0, "no_unique_vlan_with_gateway")
	}
	vlan := candidates[0]
	have := cfg.VLANs[vlan]
	want := have
	want.VNI = vni
	return safeTarget(cfg, vlan, []fabricplan.Op{fabricplan.VLANOp{VLAN: vlan, Have: &have, Want: &want}})
}

func gatewayContext(svi fabricdevice.Interface, src source) string {
	switch {
	case svi.VRF != src.vrf:
		return "vrf_differs"
	case !svi.Anycast:
		return "ineligible"
	case len(svi.Secondary) != 0 || (len(svi.Addresses) > 0 && !slices.Equal(svi.Addresses, []netip.Prefix{src.address})):
		return "gateway_conflict"
	}
	return ""
}

func blockedPlan(vlan sdk.VLAN, reason string) targetPlan {
	return targetPlan{vlan: vlan, group: groupBlocked, reason: reason}
}

func safeTarget(cfg *fabricdevice.Config, vlan sdk.VLAN, ops []fabricplan.Op) targetPlan {
	if !vlan.Valid() || fabricplan.Safe(cfg, ops) != nil {
		return blockedPlan(vlan, "ineligible")
	}
	return targetPlan{vlan: vlan, ops: ops, group: groupReady}
}

// bindPlan persists a change envelope with the exact configuration digest.
func bindPlan(d device.Device, profile string, vlan int, cfg *fabricdevice.Config, ops []fabricplan.Op, now time.Time) (plannedTarget, error) {
	changes, err := fabricplan.NewChangeset(ops, nxos.Renderer{})
	if err != nil {
		return plannedTarget{}, fmt.Errorf("fabric: build changeset: %w", err)
	}
	target := planDevice(d, profile)
	plan, err := fabricplan.NewPlan(change.Meta{ID: target.ID, Created: now}, target, cfg, changes)
	if err != nil {
		return plannedTarget{}, fmt.Errorf("fabric: bind plan: %w", err)
	}
	envelope, err := plan.Envelope()
	if err != nil {
		return plannedTarget{}, fmt.Errorf("fabric: build plan envelope: %w", err)
	}
	body, err := json.Marshal(envelope)
	if err != nil {
		return plannedTarget{}, fmt.Errorf("fabric: encode plan: %w", err)
	}
	script := plan.Script()
	return plannedTarget{
		device: d, profile: profile, vlan: vlan, plan: body, planSHA256: string(evidence.DigestOf(body)),
		fingerprint: string(plan.Baseline()), commands: commandTexts(script.Commands), rollback: commandTexts(script.Rollback),
	}, nil
}

func planDevice(d device.Device, profile string) netdevice.Device {
	addr, _ := netip.ParseAddr(hostOf(d))
	return netdevice.Device{ID: strconv.FormatInt(d.ID, 10), Name: d.Name, Mgmt: addr, Platform: profile}.Normalize()
}

func commandTexts(commands []change.Command) []string {
	out := make([]string, 0, len(commands))
	for _, cmd := range commands {
		out = append(out, cmd.Text)
	}
	return out
}

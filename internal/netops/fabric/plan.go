package fabric

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"

	sdk "github.com/gatework/fabric"
	fabricdevice "github.com/gatework/fabric/device"
	"github.com/gatework/fabric/review"
	"github.com/gatework/netops/v2/change"
	netdevice "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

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
	RequiredPorts   []string `json:"requiredPorts,omitempty" binding:"max=64,dive,required,max=160"`
	SourceDeviceID  int64    `json:"sourceDeviceId" binding:"required,gt=0"`
	Kind            string   `json:"kind" binding:"required,oneof=svi_gateway_add vlan_vni_add svi_acl"`
	VNI             int      `json:"vni" binding:"required,min=1,max=16777214"`
	Direction       string   `json:"direction" binding:"omitempty,oneof=in out"`
	TargetDeviceIDs []int64  `json:"targetDeviceIds" binding:"omitempty,max=500,dive,gt=0"`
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
	scope       TargetScope
	device      device.Device
	profile     string
	vlan        int
	plan        []byte
	planSHA256  string
	fingerprint string
	commands    []string
	rollback    []string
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
	if spec.VNI < 1 || spec.VNI > int(sdk.MaxVNI) {
		return nil, ErrTargets.WithMessage("VNI 超出可用范围")
	}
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
	var values review.Source
	if spec.Kind != kindSVIACL {
		values, err = review.NewSource(typedDevice(src, m.obs[src.ID], m.fabric, s.now()), sdk.VNI(spec.VNI))
		if err != nil {
			return nil, ErrSource.WithMessage("标准设备缺少完整、最新、唯一的 VNI 网关证据")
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
			return nil, ErrTargets.WithMessage("目标设备不能重复")
		}
		seen[id] = true
		out = append(out, s.candidate(ctx, m, byID, id, spec, values))
	}
	return out, nil
}

// candidate classifies one target.
func (s *Service) candidate(ctx context.Context, m model, byID map[int64]device.Device, id int64, spec ChangeSpec, src review.Source) Candidate {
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
	if spec.Kind == kindSVIACL {
		c.Reason = aclVerificationUnsupported
		return c
	}
	target, err := review.PlanIncrement(ctx, review.Increment{
		Kind: review.Kind(spec.Kind), Source: src, SourceID: strconv.FormatInt(spec.SourceDeviceID, 10),
		Target: typedDevice(d, m.obs[id], m.fabric, s.now()), Device: planDevice(d, platformNXOS), Created: s.now(),
	})
	if err != nil {
		c.Reason = "plan_invalid"
		return c
	}
	if target.VLAN != 0 {
		c.VLAN = new(int(target.VLAN))
	}
	if target.Status != review.Ready {
		c.group, c.Reason = string(target.Status), target.Reason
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
	case roleOf(resolved.Device) != sdk.RoleLeaf || !sameTarget(target.Plan, resolved.Device, resolved.Profile):
		c.Reason = "device_changed"
		return c
	}
	p, err := bindPlan(d, resolved.Profile, int(target.VLAN), target.Plan)
	if err != nil {
		c.Reason = "plan_invalid"
		return c
	}
	p.scope, err = s.freezeTarget(ctx, m, spec, resolved, target.Plan.Segment())
	if errors.Is(err, errOwnerRequired) {
		c.Reason = "execution_owner_required"
		return c
	}
	if err != nil {
		c.Reason = "assurance_unavailable"
		return c
	}
	c.group, c.Commands, c.plan = groupReady, p.commands, &p
	return c
}

func bindPlan(d device.Device, profile string, vlan int, p *review.Plan) (plannedTarget, error) {
	if p == nil || !sameTarget(p, d, profile) {
		return plannedTarget{}, change.ErrInvalid
	}
	body, err := p.Encode()
	if err != nil {
		return plannedTarget{}, err
	}
	script := p.Script()
	return plannedTarget{device: d, profile: profile, vlan: vlan, plan: body, planSHA256: string(evidence.DigestOf(body)), fingerprint: string(p.Baseline()), commands: commandTexts(script.Commands), rollback: commandTexts(script.Rollback)}, nil
}

func sameTarget(p *review.Plan, d device.Device, profile string) bool {
	target, bound := p.Target(), planDevice(d, profile)
	return d.ID > 0 && target.ID == bound.ID && target.Name == bound.Name && target.Mgmt == bound.Mgmt && target.Platform == bound.Platform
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

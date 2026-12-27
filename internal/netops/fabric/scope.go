package fabric

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	sdk "github.com/gatework/fabric"
	fabricdevice "github.com/gatework/fabric/device"
	"github.com/gatework/fabric/review"
	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/assurance"
	"github.com/gatework/netops/v2/evidence"
)

// SetAssurance connects the read-only providers and execution authorizer during assembly.
func (s *Service) SetAssurance(a *assurance.Service, allowed func(context.Context, int64, string) (bool, error)) {
	s.assurance = a
	s.allowed = allowed
}

// TargetScope binds the approved plan to device incarnations, memberships and evidence.
type TargetScope struct {
	ExecutionOwner string          `json:"execution_owner"`
	VRF            string          `json:"vrf"`
	FabricID       int64           `json:"fabricId"`
	Region         string          `json:"region"`
	VNI            int             `json:"vni"`
	Source         access.Identity `json:"source"`
	Target         access.Identity `json:"target"`
	SourceMember   int64           `json:"sourceMember"`
	TargetMember   int64           `json:"targetMember"`
	RequiredPorts  []string        `json:"requiredPorts,omitempty"`
	Business       assurance.Scope `json:"business"`
}

func (s *Service) freezeTarget(ctx context.Context, m model, spec ChangeSpec, target access.Target, segment review.Segment) (TargetScope, error) {
	source, err := s.resolver.Resolve(ctx, spec.SourceDeviceID, access.ModeRead)
	if err != nil || source.Profile != platformNXOS || source.Device.IdentityConflict || target.Device.IdentityConflict {
		return TargetScope{}, errPlanUnavailable
	}
	id := target.Device.ID
	scope := TargetScope{FabricID: m.fabric.ID, Region: m.fabric.Code, VNI: spec.VNI, VRF: segment.VRF, ExecutionOwner: "motor", Source: source.Identity(), Target: target.Identity(),
		SourceMember: m.generations[spec.SourceDeviceID], TargetMember: m.generations[id], RequiredPorts: spec.RequiredPorts}
	if scope.SourceMember <= 0 || segment.Region != scope.Region || int(segment.VNI) != spec.VNI || segment.VRF == "" ||
		source.Device.IdentityGeneration != m.obs[spec.SourceDeviceID][string(fabricdevice.DimConfig)].IdentityGeneration ||
		target.Device.IdentityGeneration != m.obs[id][string(fabricdevice.DimConfig)].IdentityGeneration {
		return TargetScope{}, errPlanUnavailable
	}
	if err := scope.requireOwner(s.db.WithContext(ctx)); err != nil {
		return TargetScope{}, err
	}
	cfg, err := configuration(m.obs[id][string(fabricdevice.DimConfig)], m.fabric, s.now())
	if err != nil {
		return TargetScope{}, err
	}
	ports := affectedPorts(cfg, segment.VLAN, spec.RequiredPorts)
	scope.Business, err = s.assurance.Freeze(s.db.WithContext(ctx), id, scope.Target.Generation, ports)
	if err != nil {
		return TargetScope{}, err
	}
	for _, binding := range scope.Business.Bindings {
		if binding.VRF != "" && binding.VRF != scope.VRF {
			return TargetScope{}, errPlanUnavailable
		}
	}
	for _, p := range spec.RequiredPorts {
		name, _ := fabricdevice.CanonicalInterface(strings.TrimSpace(p))
		if !slices.ContainsFunc(scope.Business.Bindings, func(b assurance.Binding) bool {
			n, _ := fabricdevice.CanonicalInterface(b.Port)
			return name == n
		}) {
			return TargetScope{}, errPlanUnavailable
		}
	}
	return scope, nil
}

func affectedPorts(cfg *fabricdevice.Config, vlan sdk.VLAN, required []string) []string {
	ports := map[string]bool{vlan.SVI(): true}
	for _, p := range required {
		name, _ := fabricdevice.CanonicalInterface(strings.TrimSpace(p))
		ports[name] = true
	}
	for name, in := range cfg.Interfaces {
		if in.Carries(vlan) {
			ports[name] = true
		}
	}
	for name, in := range cfg.Interfaces {
		if in.ChannelGroup > 0 && ports[name] {
			ports["port-channel"+strconv.Itoa(in.ChannelGroup)] = true
		}
	}
	for name, in := range cfg.Interfaces {
		if in.ChannelGroup > 0 && ports["port-channel"+strconv.Itoa(in.ChannelGroup)] {
			ports[name] = true
		}
	}
	return slices.Sorted(maps.Keys(ports))
}

func reviewDigest(ch Change, targets []ChangeTarget) string {
	type revision struct {
		DeviceID       int64
		Position, VLAN int
		Plan           string
		Scope          TargetScope
	}
	rows := make([]revision, 0, len(targets))
	for _, t := range targets {
		rows = append(rows, revision{t.DeviceID, t.Position, t.VLAN, t.PlanSHA256, t.AssuranceScope})
	}
	body, err := json.Marshal(struct {
		Payload string
		Targets []revision
	}{ch.PayloadHash, rows})
	if err != nil {
		return ""
	}
	return string(evidence.DigestOf(body))
}

var errOwnerRequired = fmt.Errorf("%w: Motor ownership required", errPlanUnavailable)

// requireOwner checks the current Motor roster. A caller-supplied SDK plan
// or an old assignment cannot confer permission on its own.
func (scope TargetScope) requireOwner(db *gorm.DB) error {
	if scope.ExecutionOwner != "motor" || scope.TargetMember <= 0 || scope.Target.Generation <= 0 {
		return errOwnerRequired
	}
	var member Member
	err := db.Select("generation").Where("device_id = ? AND fabric_id = ? AND generation = ?", scope.Target.ID, scope.FabricID, scope.TargetMember).
		Where("execution_owner = ? AND owner_identity_generation = ?", "motor", scope.Target.Generation).
		Where("EXISTS (SELECT 1 FROM devices d WHERE d.id = fabric_members.device_id AND d.identity_generation = fabric_members.owner_identity_generation AND NOT d.identity_conflict)").
		Take(&member).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return errOwnerRequired
	}
	if err != nil {
		return fmt.Errorf("fabric: verify execution owner: %w", err)
	}
	return nil
}

func (tg ChangeTarget) domain() assurance.Domain {
	return assurance.Domain{VLAN: tg.VLAN, VRF: tg.AssuranceScope.VRF}
}

func (s *Service) lockScope(tx *gorm.DB, scope TargetScope) error {
	var f Fabric
	if err := tx.Clauses(clause.Locking{Strength: "SHARE"}).Take(&f, "id = ? AND code = ?", scope.FabricID, scope.Region).Error; err != nil {
		return errPlanUnavailable
	}
	for _, id := range []access.Identity{scope.Source, scope.Target} {
		if err := id.Lock(tx, id == scope.Target); err != nil {
			return err
		}
		if id == scope.Target {
			if err := scope.requireOwner(tx.Clauses(clause.Locking{Strength: "SHARE"})); err != nil {
				return err
			}
			continue
		}
		generation, err := memberGeneration(tx.Clauses(clause.Locking{Strength: "SHARE"}), scope.FabricID, id.ID)
		if err != nil || generation != scope.SourceMember {
			return errPlanUnavailable
		}
	}
	return s.assurance.Recheck(tx, scope.Target.ID, scope.Target.Generation, scope.Business)
}

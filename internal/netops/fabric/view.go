package fabric

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	sdk "github.com/gatework/fabric"
	fabricdevice "github.com/gatework/fabric/device"

	"github.com/gatework/motor/internal/netops/device"
)

// Node is one member with the state of its evidence and findings.
type Node struct {
	DeviceID   int64             `json:"deviceId"`
	Name       string            `json:"name"`
	IP         string            `json:"ip"`
	Model      string            `json:"model"`
	Role       string            `json:"role"`
	Coverage   map[string]string `json:"coverage"`
	ObservedAt *time.Time        `json:"observedAt"`
	Counts     map[string]int    `json:"counts"`
}

// SegmentDevice is a column of the segment matrix.
type SegmentDevice struct {
	DeviceID int64  `json:"deviceId"`
	Name     string `json:"name"`
	Role     string `json:"role"`
	Complete bool   `json:"complete"`
}

// SegmentCell is one VNI as deployed on one device.
type SegmentCell struct {
	DeviceID  int64             `json:"deviceId"`
	VLAN      *int              `json:"vlan"`
	VRF       string            `json:"vrf"`
	Addresses []string          `json:"addresses"`
	Anycast   bool              `json:"anycast"`
	ACLs      map[string]string `json:"acls"`
	Missing   []string          `json:"missing"`
}

// Segment is one L2 VNI across the fabric's leaves and borders.
type Segment struct {
	VNI        int           `json:"vni"`
	Consistent *bool         `json:"consistent"` // nil when coverage cannot prove agreement
	Cells      []SegmentCell `json:"cells"`
}

// Segments is the VNI/VLAN matrix: spines carry no segments and are left
// out; borders are listed with their role so they can be shown apart.
type Segments struct {
	Devices  []SegmentDevice `json:"devices"`
	Segments []Segment       `json:"segments"`
}

// VPCMember is one side of a vPC pair.
type VPCMember struct {
	DeviceID          int64  `json:"deviceId"`
	Name              string `json:"name"`
	Role              string `json:"role"`
	PeerStatus        string `json:"peerStatus"`
	KeepaliveStatus   string `json:"keepaliveStatus"`
	ConsistencyStatus string `json:"consistencyStatus"`
	KeepaliveSource   string `json:"keepaliveSource"`
	KeepaliveDest     string `json:"keepaliveDestination"`
}

// VPCGroup is a vPC domain identified by both ends: the domain ID and
// mutually matching peer-keepalive addresses. An unpaired member is a
// group of one.
type VPCGroup struct {
	DomainID int         `json:"domainId"`
	Paired   bool        `json:"paired"`
	Members  []VPCMember `json:"members"`
}

// Nodes lists the members with their evidence coverage and the finding
// counts of the latest assessment.
func (s *Service) Nodes(ctx context.Context, fabricID int64) ([]Node, error) {
	m, err := s.loadModel(ctx, fabricID)
	if err != nil {
		return nil, err
	}
	counts := map[int64]map[string]int{}
	if a, err := s.latestAssessment(ctx, fabricID); err != nil {
		return nil, err
	} else if a != nil {
		var rows []struct {
			DeviceID int64
			Severity string
			N        int
		}
		if err := s.db.WithContext(ctx).Model(&Finding{}).Select("device_id, severity, count(*) AS n").
			Where("assessment_id = ? AND device_id IS NOT NULL", a.ID).Group("device_id, severity").Scan(&rows).Error; err != nil {
			return nil, fmt.Errorf("fabric: node findings %d: %w", fabricID, err)
		}
		for _, r := range rows {
			if counts[r.DeviceID] == nil {
				counts[r.DeviceID] = map[string]int{}
			}
			counts[r.DeviceID][r.Severity] = r.N
		}
	}
	now := s.now()
	out := make([]Node, 0, len(m.devices))
	for _, d := range m.devices {
		n := Node{DeviceID: d.ID, Name: d.Name, IP: d.IP, Model: d.Model, Role: roleName(d),
			Coverage: map[string]string{}, Counts: counts[d.ID]}
		if n.Counts == nil {
			n.Counts = map[string]int{}
		}
		for _, dim := range fabricdevice.Dimensions() {
			o, ok := m.obs[d.ID][string(dim)]
			if !ok {
				n.Coverage[dimensionName(dim)] = "missing"
				continue
			}
			status := effectiveStatus(o, m.fabric, now)
			n.Coverage[dimensionName(dim)] = string(status)
			if status.Usable() && (n.ObservedAt == nil || o.ObservedAt.After(*n.ObservedAt)) {
				at := o.ObservedAt
				n.ObservedAt = &at
			}
		}
		out = append(out, n)
	}
	return out, nil
}

// Segments builds the VNI/VLAN matrix from configuration evidence.
func (s *Service) Segments(ctx context.Context, fabricID int64) (Segments, error) {
	m, err := s.loadModel(ctx, fabricID, string(fabricdevice.DimConfig))
	if err != nil {
		return Segments{}, err
	}
	out := Segments{Devices: []SegmentDevice{}, Segments: []Segment{}}
	byVNI := map[int][]SegmentCell{}
	now := s.now()
	for _, d := range m.devices {
		if r := roleOf(d); r != sdk.RoleLeaf && r != sdk.RoleBorder {
			continue
		}
		cfg, err := configuration(m.obs[d.ID][string(fabricdevice.DimConfig)], m.fabric, now)
		out.Devices = append(out.Devices, SegmentDevice{DeviceID: d.ID, Name: d.Name, Role: roleName(d), Complete: err == nil})
		if err != nil {
			continue
		}
		for _, svc := range cfg.Segments() {
			byVNI[int(svc.VNI)] = append(byVNI[int(svc.VNI)], segmentCell(d, svc))
		}
	}
	for _, vni := range slices.Sorted(maps.Keys(byVNI)) {
		cells := byVNI[vni]
		out.Segments = append(out.Segments, Segment{VNI: vni, Cells: cells, Consistent: consistent(cells, out.Devices)})
	}
	return out, nil
}

// VPCGroups pairs members into vPC domains.
func (s *Service) VPCGroups(ctx context.Context, fabricID int64) ([]VPCGroup, error) {
	m, err := s.loadModel(ctx, fabricID, string(fabricdevice.DimConfig), string(fabricdevice.DimVPC))
	if err != nil {
		return nil, err
	}
	now := s.now()
	type side struct {
		member VPCMember
		domain int
	}
	var sides []side
	for _, d := range m.devices {
		td := typedDevice(d, m.obs[d.ID], m.fabric, now)
		if td == nil || !td.Configured() || td.Config.VPC == nil {
			continue
		}
		dom := td.Config.VPC
		vm := VPCMember{DeviceID: d.ID, Name: d.Name, KeepaliveSource: dom.KeepaliveSource, KeepaliveDest: dom.KeepaliveDest}
		if state := td.State.VPC; state != nil {
			vm.Role, vm.PeerStatus, vm.KeepaliveStatus = state.Role, state.PeerStatus, state.KeepaliveStatus
			vm.ConsistencyStatus = "failed"
			if state.ConsistencyOK {
				vm.ConsistencyStatus = "success"
			}
		}
		sides = append(sides, side{member: vm, domain: dom.ID})
	}
	out := []VPCGroup{}
	used := make([]bool, len(sides))
	for i, a := range sides {
		if used[i] {
			continue
		}
		used[i] = true
		g := VPCGroup{DomainID: a.domain, Members: []VPCMember{a.member}}
		for j := i + 1; j < len(sides); j++ {
			b := sides[j]
			if !used[j] && b.domain == a.domain && a.member.KeepaliveDest != "" &&
				a.member.KeepaliveDest == b.member.KeepaliveSource && b.member.KeepaliveDest == a.member.KeepaliveSource {
				used[j], g.Paired = true, true
				g.Members = append(g.Members, b.member)
				break
			}
		}
		out = append(out, g)
	}
	slices.SortFunc(out, func(x, y VPCGroup) int {
		return cmp.Or(cmp.Compare(x.DomainID, y.DomainID), cmp.Compare(x.Members[0].Name, y.Members[0].Name))
	})
	return out, nil
}

func segmentCell(d device.Device, svc fabricdevice.Segment) SegmentCell {
	c := SegmentCell{DeviceID: d.ID, Addresses: []string{}, ACLs: map[string]string{}, Missing: append([]string{}, svc.Gaps()...)}
	if vlan, ok := svc.VLAN(); ok {
		v := int(vlan)
		c.VLAN = &v
	}
	if svi := svc.SVI; svi != nil {
		c.VRF, c.Anycast = svi.VRF, svi.Anycast
		for _, addr := range svi.Addresses {
			c.Addresses = append(c.Addresses, addr.String())
		}
		if svi.ACLIn != "" {
			c.ACLs["in"] = svi.ACLIn
		}
		if svi.ACLOut != "" {
			c.ACLs["out"] = svi.ACLOut
		}
	}
	return c
}

// consistent requires complete configuration evidence for every leaf. A
// proven gap or difference takes precedence over another leaf's unknown
// state. Border segments are displayed but do not establish leaf agreement.
func consistent(cells []SegmentCell, devices []SegmentDevice) *bool {
	byDevice := make(map[int64]SegmentCell, len(cells))
	for _, c := range cells {
		byDevice[c.DeviceID] = c
	}
	var first *SegmentCell
	unknown := false
	for _, d := range devices {
		if d.Role != sdk.RoleLeaf.String() {
			continue
		}
		if !d.Complete {
			unknown = true
			continue
		}
		c, exists := byDevice[d.DeviceID]
		if !exists || len(c.Missing) > 0 {
			return new(false)
		}
		if first == nil {
			first = &c
			continue
		}
		if c.VRF != first.VRF || c.Anycast != first.Anycast || !slices.Equal(c.Addresses, first.Addresses) || !maps.Equal(c.ACLs, first.ACLs) {
			return new(false)
		}
	}
	if unknown || first == nil {
		return nil
	}
	return new(true)
}

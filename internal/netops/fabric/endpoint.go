package fabric

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	sdk "github.com/gatework/fabric"
	fabricdevice "github.com/gatework/fabric/device"
	"github.com/gatework/fabric/observation"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/motor/internal/netops/assurance"
	"github.com/gatework/motor/internal/platform/page"
)

// EndpointFilter searches endpoints by complete MAC address, IP address or
// CIDR, optionally within one fabric.
type EndpointFilter struct {
	page.Query

	Keyword  string `form:"keyword" binding:"required,max=64"`
	FabricID int64  `form:"fabricId" binding:"min=0"`
	VLAN     int    `form:"vlan" binding:"min=0,max=4094"`
	VNI      int    `form:"vni" binding:"min=0,max=16777214"`
	VRF      string `form:"vrf" binding:"max=128"`
}

// Endpoint is one place a MAC or host address was observed. Local means
// learned on a port of the device; remote means reached through a VTEP.
type Endpoint struct {
	Observations       []assurance.ObservationRef `json:"observations,omitempty"`
	FabricID           int64                      `json:"fabricId"`
	FabricCode         string                     `json:"fabricCode"`
	DeviceID           int64                      `json:"deviceId"`
	DeviceName         string                     `json:"deviceName"`
	MAC                string                     `json:"mac"`
	IP                 string                     `json:"ip"`
	VLAN               *int                       `json:"vlan"`
	Topology           *int                       `json:"topology"`
	VNI                *int                       `json:"vni"`
	VRF                string                     `json:"vrf"`
	PeerLearned        bool                       `json:"peerLearned"`
	Bundle             string                     `json:"bundle"`
	Members            []string                   `json:"members,omitempty"`
	Owners             []string                   `json:"owners,omitempty"`
	Conflict           bool                       `json:"conflict"`
	MemberGeneration   int64                      `json:"memberGeneration"`
	IdentityGeneration int64                      `json:"identityGeneration"`
	CollectionID       int64                      `json:"collectionId"`
	Location           string                     `json:"location"`
	Interface          string                     `json:"interface"`
	NextHop            string                     `json:"nextHop"`
	Source             string                     `json:"source"`
	Evidence           string                     `json:"evidence"`
	ObservedAt         time.Time                  `json:"observedAt"`
}

// EndpointGap is an unavailable table, including on devices with no matches.
type EndpointGap struct {
	FabricID  int64  `json:"fabricId"`
	DeviceID  int64  `json:"deviceId"`
	Dimension string `json:"dimension"`
	Status    string `json:"status"`
}

// EndpointResult keeps incomplete coverage visible even on an empty page.
type EndpointResult struct {
	page.Result[Endpoint]
	Missing []EndpointGap `json:"missing"`
}

// endpointQuery is a parsed search keyword: a MAC or a prefix.
type endpointQuery struct {
	mac    sdk.MAC
	prefix netip.Prefix
}

var endpointDimensions = []string{
	string(fabricdevice.DimConfig), string(fabricdevice.DimNVEVNIs), string(fabricdevice.DimPortChannels),
	string(fabricdevice.DimMACs), string(fabricdevice.DimL2Routes), string(fabricdevice.DimMACIPs),
}

// Endpoints locates MAC or IP endpoints in the stored runtime evidence.
func (s *Service) Endpoints(ctx context.Context, f EndpointFilter) (EndpointResult, error) {
	rows, gaps, err := s.LocateEndpoints(ctx, f)
	if err != nil {
		return EndpointResult{}, err
	}
	return EndpointResult{Result: page.Slice(rows, f.Query), Missing: gaps}, nil
}

// LocateEndpoints returns all matching paths and coverage for correlation
// before pagination. The SDK keeps bridge and routing scopes per region.
func (s *Service) LocateEndpoints(ctx context.Context, f EndpointFilter) ([]Endpoint, []EndpointGap, error) {
	q, err := parseEndpoint(f.Keyword)
	if err != nil || f.FabricID < 0 || f.VLAN < 0 || f.VLAN > int(sdk.MaxVLAN) || f.VNI < 0 || f.VNI > int(sdk.MaxVNI) {
		return nil, nil, ErrEndpointKeyword
	}
	var fabrics []Fabric
	db := s.db.WithContext(ctx).Order("code")
	if f.FabricID > 0 {
		db = db.Where("id = ?", f.FabricID)
	}
	if err := db.Find(&fabrics).Error; err != nil {
		return nil, nil, fmt.Errorf("fabric: endpoint fabrics: %w", err)
	}
	var out []Endpoint
	gaps := []EndpointGap{}
	for _, fb := range fabrics {
		m, err := s.loadModel(ctx, fb.ID, endpointDimensions...)
		if err != nil {
			return nil, nil, err
		}
		now := s.now()
		switches := make([]*fabricdevice.Switch, 0, len(m.devices))
		bases := make(map[string]Endpoint, len(m.devices))
		for _, d := range m.devices {
			sw, _ := switchWithCoverage(d, m.obs[d.ID], fb, now)
			switches = append(switches, sw)
			bases[sw.Key()] = Endpoint{FabricID: fb.ID, FabricCode: fb.Code, DeviceID: d.ID, DeviceName: d.Name,
				IdentityGeneration: d.IdentityGeneration, MemberGeneration: m.generations[d.ID]}
		}
		locations, err := observation.Locate(ctx, switches, observation.EndpointQuery{
			MAC: q.mac, Prefix: q.prefix, Region: fb.Code, VLAN: sdk.VLAN(f.VLAN), VNI: sdk.VNI(f.VNI), VRF: strings.TrimSpace(f.VRF),
		})
		if err != nil {
			return nil, nil, fmt.Errorf("fabric: locate endpoints: %w", err)
		}
		for _, gap := range locations.Missing {
			gaps = append(gaps, EndpointGap{FabricID: fb.ID, DeviceID: bases[gap.Device.Key()].DeviceID, Dimension: dimensionName(gap.Dimension), Status: string(gap.Status)})
		}
		for _, l := range locations.Matches {
			base := bases[l.Device.Key()]
			out = append(out, fromLocation(base, l, m.obs[base.DeviceID], fb, now))
		}
	}
	slices.SortStableFunc(out, func(a, b Endpoint) int {
		return cmp.Or(cmp.Compare(a.FabricCode, b.FabricCode), cmp.Compare(a.Location, b.Location), cmp.Compare(a.DeviceName, b.DeviceName))
	})
	return out, gaps, nil
}

func fromLocation(e Endpoint, l observation.Location, obs map[string]Observation, f Fabric, now time.Time) Endpoint {
	source := obs[string(l.Source)]
	e.Source, e.Evidence, e.ObservedAt = dimensionName(l.Source), string(l.Status), source.ObservedAt
	if source.CollectionID != nil {
		e.CollectionID = *source.CollectionID
	}
	dims := []evidence.Dimension{l.Source, l.PortSource}
	if l.VLAN.Valid() {
		dims = append(dims, fabricdevice.DimConfig, fabricdevice.DimNVEVNIs)
	}
	if l.Bundle != "" || len(l.Members) > 0 {
		dims = append(dims, fabricdevice.DimPortChannels)
	}
	e.Observations, e.ObservedAt = references(obs, f, now, dims...)
	e.MAC, e.Interface, e.VRF = string(l.MAC), l.Port, l.VRF
	e.PeerLearned, e.Conflict = l.PeerLearned, l.Conflict
	e.Bundle, e.Members, e.Owners = l.Bundle, l.Members, l.Owners
	if l.VLAN.Valid() {
		vlan := int(l.VLAN)
		e.VLAN = &vlan
		if l.Source != fabricdevice.DimMACs {
			e.Topology = &vlan
		}
	}
	if l.VNI.Valid() {
		vni := int(l.VNI)
		e.VNI = &vni
	}
	if l.IP.IsValid() {
		e.IP = l.IP.String()
	}
	switch {
	case l.PeerLearned:
		e.Location = "peer"
	case l.Remote.IsValid():
		e.Location, e.NextHop = "remote", l.Remote.String()
	case l.Local && l.Port != "":
		e.Location = "local"
	default:
		e.Location = "unknown"
	}
	return e
}

// references preserves source and latest attempt together. The aggregate
// time represents the oldest usable dimension, not a synthetic single batch.
func references(obs map[string]Observation, f Fabric, now time.Time, dims ...evidence.Dimension) ([]assurance.ObservationRef, time.Time) {
	seen := make(map[evidence.Dimension]bool, len(dims))
	var refs []assurance.ObservationRef
	var oldest time.Time
	for _, dim := range dims {
		o, ok := obs[string(dim)]
		if dim == "" || !ok || seen[dim] {
			continue
		}
		seen[dim] = true
		status := effectiveStatus(o, f, now)
		ref := assurance.ObservationRef{Dimension: dimensionName(dim), ObservedAt: o.ObservedAt, Status: string(status), AttemptedAt: o.AttemptedAt, AttemptStatus: o.AttemptStatus}
		if o.CollectionID != nil {
			ref.CollectionID = *o.CollectionID
		}
		if o.AttemptCollectionID != nil {
			ref.AttemptCollectionID = *o.AttemptCollectionID
		}
		if status.Usable() && (oldest.IsZero() || o.ObservedAt.Before(oldest)) {
			oldest = o.ObservedAt
		}
		refs = append(refs, ref)
	}
	return refs, oldest
}

func parseEndpoint(keyword string) (endpointQuery, error) {
	k := strings.TrimSpace(keyword)
	if a, err := netip.ParseAddr(k); err == nil {
		return endpointQuery{prefix: netip.PrefixFrom(a, a.BitLen())}, nil
	}
	if p, err := netip.ParsePrefix(k); err == nil {
		return endpointQuery{prefix: p.Masked()}, nil
	}
	if mac, err := sdk.ParseMAC(k); err == nil {
		return endpointQuery{mac: mac}, nil
	}
	return endpointQuery{}, ErrEndpointKeyword
}

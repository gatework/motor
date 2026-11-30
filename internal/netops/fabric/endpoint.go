package fabric

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	fabricdevice "github.com/gatework/fabric/device"
	"github.com/gatework/netops/evidence"

	"github.com/gatework/motor/internal/platform/page"
)

// EndpointFilter searches endpoints by complete MAC address, IP address or
// CIDR, optionally within one fabric.
type EndpointFilter struct {
	page.Query

	Keyword  string `form:"keyword" binding:"required,max=64"`
	FabricID int64  `form:"fabricId"`
}

// Endpoint is one place a MAC or host address was observed. Local means
// learned on a port of the device; remote means reached through a VTEP.
type Endpoint struct {
	FabricID   int64     `json:"fabricId"`
	FabricCode string    `json:"fabricCode"`
	DeviceID   int64     `json:"deviceId"`
	DeviceName string    `json:"deviceName"`
	MAC        string    `json:"mac"`
	IP         string    `json:"ip"`
	VLAN       *int      `json:"vlan"`
	Topology   *int      `json:"topology"`
	Location   string    `json:"location"`
	Interface  string    `json:"interface"`
	NextHop    string    `json:"nextHop"`
	Source     string    `json:"source"`
	Evidence   string    `json:"evidence"`
	ObservedAt time.Time `json:"observedAt"`
}

// endpointQuery is a parsed search keyword: a MAC or a prefix.
type endpointQuery struct {
	mac    string
	prefix netip.Prefix
}

var endpointDimensions = []string{string(fabricdevice.DimMACs), string(fabricdevice.DimL2Routes), string(fabricdevice.DimMACIPs)}

// Endpoints locates MAC or IP endpoints in the stored runtime evidence.
func (s *Service) Endpoints(ctx context.Context, f EndpointFilter) (page.Result[Endpoint], error) {
	q, err := parseEndpoint(f.Keyword)
	if err != nil {
		return page.Result[Endpoint]{}, err
	}
	var fabrics []Fabric
	db := s.db.WithContext(ctx).Order("code")
	if f.FabricID > 0 {
		db = db.Where("id = ?", f.FabricID)
	}
	if err := db.Find(&fabrics).Error; err != nil {
		return page.Result[Endpoint]{}, fmt.Errorf("fabric: endpoint fabrics: %w", err)
	}
	var out []Endpoint
	for _, fb := range fabrics {
		m, err := s.loadModel(ctx, fb.ID, endpointDimensions...)
		if err != nil {
			return page.Result[Endpoint]{}, err
		}
		for _, d := range m.devices {
			td := typedDevice(d, m.obs[d.ID], fb, s.now())
			if td == nil {
				continue
			}
			base := Endpoint{FabricID: fb.ID, FabricCode: fb.Code, DeviceID: d.ID, DeviceName: d.Name}
			out = append(out, q.find(base, td, m.obs[d.ID])...)
		}
	}
	slices.SortStableFunc(out, func(a, b Endpoint) int {
		return cmp.Or(cmp.Compare(a.FabricCode, b.FabricCode), cmp.Compare(a.Location, b.Location), cmp.Compare(a.DeviceName, b.DeviceName))
	})
	pq := f.Normalize()
	start := min(pq.Offset(), len(out))
	end := min(start+pq.PageSize, len(out))
	return page.New(out[start:end], int64(len(out)), pq), nil
}

// find returns the device's observations of the endpoint.
func (q endpointQuery) find(base Endpoint, td *fabricdevice.Switch, obs map[string]Observation) []Endpoint {
	var out []Endpoint
	stamp := func(e Endpoint, dim evidence.Dimension) Endpoint {
		o := obs[string(dim)]
		e.Source, e.Evidence, e.ObservedAt = dimensionName(dim), string(td.Coverage.Status(dim)), o.ObservedAt
		return e
	}
	if q.mac != "" {
		for _, m := range td.State.MACs {
			if normalizeMAC(string(m.MAC)) != q.mac {
				continue
			}
			e := base
			e.MAC, e.Location, e.Interface = string(m.MAC), "local", m.Port
			if m.VLAN != 0 {
				vlan := int(m.VLAN)
				e.VLAN = &vlan
			}
			if m.RemoteVTEP != "" {
				e.Location, e.Interface, e.NextHop = "remote", "", m.RemoteVTEP
			}
			out = append(out, stamp(e, fabricdevice.DimMACs))
		}
		for _, r := range td.State.L2Routes {
			if normalizeMAC(string(r.MAC)) == q.mac {
				out = append(out, stamp(routeEndpoint(base, string(r.MAC), "", r.Topology, r.Producer, r.NextHops), fabricdevice.DimL2Routes))
			}
		}
	}
	for _, r := range td.State.MACIPs {
		addr, err := netip.ParseAddr(r.IP)
		hit := (q.mac != "" && normalizeMAC(string(r.MAC)) == q.mac) || (q.mac == "" && err == nil && q.prefix.Contains(addr))
		if hit {
			out = append(out, stamp(routeEndpoint(base, string(r.MAC), r.IP, r.Topology, r.Producer, r.NextHops), fabricdevice.DimMACIPs))
		}
	}
	return out
}

func routeEndpoint(base Endpoint, mac, ip, topology, producer string, hops []string) Endpoint {
	e := base
	e.MAC, e.IP, e.Location = mac, ip, "remote"
	if id, err := strconv.Atoi(topology); err == nil {
		e.Topology = &id
	}
	if strings.EqualFold(producer, "local") || strings.EqualFold(producer, "HMM") {
		e.Location = "local"
	}
	if len(hops) > 0 {
		if addr, err := netip.ParseAddr(hops[0]); err == nil {
			e.NextHop = addr.String()
		} else if e.Location == "local" && !strings.EqualFold(hops[0], "local") {
			e.Interface, _ = fabricdevice.CanonicalInterface(hops[0])
		}
	}
	return e
}

func parseEndpoint(keyword string) (endpointQuery, error) {
	k := strings.TrimSpace(keyword)
	if a, err := netip.ParseAddr(k); err == nil {
		return endpointQuery{prefix: netip.PrefixFrom(a, a.BitLen())}, nil
	}
	if p, err := netip.ParsePrefix(k); err == nil {
		return endpointQuery{prefix: p.Masked()}, nil
	}
	if mac := normalizeMAC(k); mac != "" {
		return endpointQuery{mac: mac}, nil
	}
	return endpointQuery{}, ErrEndpointKeyword
}

// normalizeMAC returns the 12 lowercase hex digits of a MAC in any common
// notation, or "" when s is not one.
func normalizeMAC(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f':
			b.WriteRune(r)
		case r == ':' || r == '-' || r == '.':
		default:
			return ""
		}
	}
	if b.Len() != 12 {
		return ""
	}
	return b.String()
}

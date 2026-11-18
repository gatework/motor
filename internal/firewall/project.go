package firewall

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"

	fm "github.com/gatework/firemon"
	"github.com/gatework/firemon/flow"
)

// Kind is the type of a native firewall object.
type Kind string

// Object kinds.
const (
	KindZone         Kind = "zone"
	KindInterface    Kind = "interface"
	KindRoute        Kind = "route"
	KindAddress      Kind = "address"
	KindAddressGroup Kind = "address_group"
	KindService      Kind = "service"
	KindServiceGroup Kind = "service_group"
	KindSchedule     Kind = "schedule"
	KindRule         Kind = "rule"
	KindRuleBinding  Kind = "rule_binding"
	KindStaticNAT    Kind = "static_nat"
	KindDynamicNAT   Kind = "dynamic_nat"
	KindNATPool      Kind = "nat_pool"
)

// Kinds lists every object kind in display order.
var Kinds = []Kind{
	KindZone, KindInterface, KindRoute, KindAddress, KindAddressGroup, KindService, KindServiceGroup,
	KindSchedule, KindRule, KindRuleBinding, KindStaticNAT, KindDynamicNAT, KindNATPool,
}

var refKinds = map[fm.Kind]Kind{
	fm.AddressObject: KindAddress, fm.AddressGroupObject: KindAddressGroup,
	fm.ServiceObject: KindService, fm.ServiceGroupObject: KindServiceGroup,
	fm.StaticNATObject: KindStaticNAT, fm.DynamicNATObject: KindDynamicNAT,
}

const maxDiagnostics = 200

// objectKey identifies an object within one snapshot.
type objectKey struct {
	kind Kind
	id   string
}

type pendingRef struct {
	from, to objectKey
	role     string
}

// Diagnostic is a parser finding about the configuration.
type Diagnostic struct {
	Code     string `json:"code"`
	Message  string `json:"message"`
	Object   string `json:"object,omitempty"`
	Line     int    `json:"line,omitempty"`
	LastLine int    `json:"lastLine,omitempty"`
}

// projection is a parsed graph flattened into rows.
type projection struct {
	objects      []Object
	refs         []pendingRef
	counts       map[Kind]int
	networks     []string
	zoneNetworks map[string][]string
	diagnostics  []Diagnostic
}

// project flattens a graph. Object IDs are assigned on insert; refs name
// objects by kind and native ID.
func project(fw *fm.Firewall) (projection, error) {
	d := fw.Export()
	p := &projector{out: projection{counts: map[Kind]int{}}}
	steps := []func(fm.Data) error{
		p.zones, p.interfaces, p.routes, p.addresses, p.addressGroups, p.services, p.serviceGroups,
		p.schedules, p.rules, p.ruleBindings, p.staticNATs, p.dynamicNATs, p.natPools,
	}
	for _, step := range steps {
		if err := step(d); err != nil {
			return projection{}, err
		}
	}
	p.out.networks, p.out.zoneNetworks = networkSummary(d)
	for i, dg := range fw.Diagnostics() {
		if i == maxDiagnostics {
			break
		}
		p.out.diagnostics = append(p.out.diagnostics, Diagnostic{
			Code: dg.Code, Message: dg.Message, Object: string(dg.Object), Line: dg.Span.First, LastLine: dg.Span.Last,
		})
	}
	return p.out, nil
}

type projector struct {
	out  projection
	from objectKey
}

// add records one object; refs added until the next add belong to it.
func (p *projector) add(kind Kind, o fm.Object, disabled bool, summary string, record any) error {
	detail, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("firewall: encode %s %s: %w", kind, o.ID, err)
	}
	p.from = objectKey{kind, string(o.ID)}
	p.out.objects = append(p.out.objects, Object{
		Kind: kind, NativeID: string(o.ID), Name: o.Name, Scope: o.Scope,
		Position: p.out.counts[kind], Disabled: disabled, Summary: summary, Detail: detail,
	})
	p.out.counts[kind]++
	return nil
}

func (p *projector) ref(kind Kind, id fm.ID, role string) {
	if id != "" {
		p.out.refs = append(p.out.refs, pendingRef{from: p.from, to: objectKey{kind, string(id)}, role: role})
	}
}

func (p *projector) addressRefs(refs []fm.AddressRef, role string) {
	for _, r := range refs {
		if k, ok := refKinds[r.Kind]; ok {
			p.ref(k, r.ID, role)
		}
	}
}

func (p *projector) serviceRefs(refs []fm.ServiceRef, role string) {
	for _, r := range refs {
		if k, ok := refKinds[r.Kind]; ok {
			p.ref(k, r.ID, role)
		}
	}
}

func (p *projector) match(m fm.Match) {
	p.addressRefs(m.Sources, "source")
	p.addressRefs(m.Destinations, "destination")
	p.serviceRefs(m.Services, "service")
	for _, z := range m.FromZones {
		p.ref(KindZone, z, "from_zone")
	}
	for _, z := range m.ToZones {
		p.ref(KindZone, z, "to_zone")
	}
	p.ref(KindSchedule, m.Schedule, "schedule")
}

func (p *projector) zones(d fm.Data) error {
	for _, r := range d.Zones {
		if err := p.add(KindZone, r.Object, false, joinLimited(formatRanges(r.Networks), 4), r); err != nil {
			return err
		}
	}
	return nil
}

func (p *projector) interfaces(d fm.Data) error {
	for _, r := range d.Interfaces {
		if err := p.add(KindInterface, r.Object, r.Disabled, joinLimited(prefixes(r.Addresses), 4), r); err != nil {
			return err
		}
		p.ref(KindZone, r.Zone, "zone")
	}
	return nil
}

func (p *projector) routes(d fm.Data) error {
	for _, r := range d.Routes {
		summary := r.Destination.String()
		if r.NextHop.IsValid() {
			summary += " via " + r.NextHop.String()
		}
		if r.Interface != "" {
			summary += " dev " + string(r.Interface)
		}
		if err := p.add(KindRoute, r.Object, false, summary, r); err != nil {
			return err
		}
		p.ref(KindInterface, r.Interface, "interface")
	}
	return nil
}

func (p *projector) addresses(d fm.Data) error {
	for _, r := range d.Addresses {
		summary := joinLimited(formatRanges(r.Ranges), 4)
		if r.FQDN != "" {
			summary = r.FQDN
		}
		if err := p.add(KindAddress, r.Object, false, summary, r); err != nil {
			return err
		}
		if k, ok := refKinds[r.VIP.Kind]; ok {
			p.ref(k, r.VIP.ID, "vip")
		}
	}
	return nil
}

func (p *projector) addressGroups(d fm.Data) error {
	for _, r := range d.AddressGroups {
		if err := p.add(KindAddressGroup, r.Object, false, strconv.Itoa(len(r.Members))+" 个成员", r); err != nil {
			return err
		}
		p.addressRefs(r.Members, "member")
	}
	return nil
}

func (p *projector) services(d fm.Data) error {
	for _, r := range d.Services {
		terms := make([]string, 0, len(r.Terms))
		for _, t := range r.Terms {
			terms = append(terms, formatTerm(t))
		}
		if err := p.add(KindService, r.Object, false, joinLimited(terms, 4), r); err != nil {
			return err
		}
	}
	return nil
}

func (p *projector) serviceGroups(d fm.Data) error {
	for _, r := range d.ServiceGroups {
		if err := p.add(KindServiceGroup, r.Object, false, strconv.Itoa(len(r.Members))+" 个成员", r); err != nil {
			return err
		}
		p.serviceRefs(r.Members, "member")
	}
	return nil
}

func (p *projector) schedules(d fm.Data) error {
	for _, r := range d.Schedules {
		summary := fmt.Sprintf("%d 个绝对时段, %d 个周期时段", len(r.Windows), len(r.Weekly))
		if err := p.add(KindSchedule, r.Object, false, summary, r); err != nil {
			return err
		}
	}
	return nil
}

func (p *projector) rules(d fm.Data) error {
	for _, r := range d.Rules {
		summary := zoneList(r.Match.FromZones, r.Match.AnyFromZone) + " → " +
			zoneList(r.Match.ToZones, r.Match.AnyToZone) + " " + actionName(r.Action)
		if err := p.add(KindRule, r.Object, r.Disabled, summary, r); err != nil {
			return err
		}
		p.match(r.Match)
	}
	return nil
}

func (p *projector) ruleBindings(d fm.Data) error {
	for _, r := range d.RuleBindings {
		summary := r.RuleSet + " " + r.Direction
		if err := p.add(KindRuleBinding, r.Object, false, summary, r); err != nil {
			return err
		}
		p.ref(KindInterface, r.Interface, "interface")
		p.ref(KindZone, r.Zone, "zone")
	}
	return nil
}

func (p *projector) staticNATs(d fm.Data) error {
	for _, r := range d.StaticNATs {
		summary := fmt.Sprintf("%d 条源映射, %d 条目的映射", len(r.Source), len(r.Destination))
		if err := p.add(KindStaticNAT, r.Object, r.Disabled, summary, r); err != nil {
			return err
		}
		p.match(r.Match)
		p.ref(KindInterface, r.Interface, "interface")
		if k, ok := refKinds[r.SourceVIP.Kind]; ok {
			p.ref(k, r.SourceVIP.ID, "source_vip")
		}
	}
	return nil
}

func (p *projector) dynamicNATs(d fm.Data) error {
	for _, r := range d.DynamicNATs {
		summary := fmt.Sprintf("stage %d #%d", r.Order.Stage, r.Order.Position)
		if err := p.add(KindDynamicNAT, r.Object, r.Disabled, summary, r); err != nil {
			return err
		}
		p.match(r.Match)
		p.ref(KindRule, r.Rule, "rule")
		p.ref(KindNATPool, r.SourcePool, "source_pool")
		p.ref(KindNATPool, r.DestinationPool, "destination_pool")
		p.ref(KindInterface, r.Interface, "interface")
	}
	return nil
}

func (p *projector) natPools(d fm.Data) error {
	for _, r := range d.NATPools {
		if err := p.add(KindNATPool, r.Object, false, joinLimited(formatRanges(r.Ranges), 4), r); err != nil {
			return err
		}
		p.ref(KindInterface, r.Interface, "interface")
	}
	return nil
}

func zoneList(ids []fm.ID, anyZone bool) string {
	if anyZone || len(ids) == 0 {
		return "any"
	}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, string(id))
	}
	return joinLimited(out, 3)
}

func prefixes(ps []netip.Prefix) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out
}

// networkSummary returns every network the configuration reaches (enabled
// interface subnets, non-default route destinations and zone networks) and, per zone
// ID, the networks of that zone and of the interfaces and routes
// (including a default route) in it.
func networkSummary(d fm.Data) ([]string, map[string][]string) {
	byZone := map[string][]flow.AddressRange{}
	ifZone := map[fm.ID]fm.ID{}
	var all []flow.AddressRange
	for _, i := range d.Interfaces {
		ifZone[i.ID] = i.Zone
		if i.Disabled {
			continue
		}
		for _, pfx := range i.Addresses {
			if r, err := flow.PrefixRange(pfx.Masked()); err == nil {
				all = append(all, r)
				if i.Zone != "" {
					byZone[string(i.Zone)] = append(byZone[string(i.Zone)], r)
				}
			}
		}
	}
	for _, rt := range d.Routes {
		r, err := flow.PrefixRange(rt.Destination.Masked())
		if err != nil {
			continue
		}
		// A default route makes its zone the reverse path of last resort,
		// but says nothing about what the firewall protects.
		if rt.Destination.Bits() > 0 {
			all = append(all, r)
		}
		if z := ifZone[rt.Interface]; z != "" {
			byZone[string(z)] = append(byZone[string(z)], r)
		}
	}
	for _, z := range d.Zones {
		all = append(all, z.Networks...)
		byZone[string(z.ID)] = append(byZone[string(z.ID)], z.Networks...)
	}
	zones := make(map[string][]string, len(byZone))
	for id, rs := range byZone {
		zones[id] = normalized(rs)
	}
	return normalized(all), zones
}

// normalized merges ranges into a sorted, disjoint list.
func normalized(rs []flow.AddressRange) []string {
	set, err := flow.NewAddressSet(rs...)
	if err != nil {
		return []string{}
	}
	return formatRanges(set.Ranges())
}

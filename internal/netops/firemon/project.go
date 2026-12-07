package firemon

import (
	"cmp"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	fm "github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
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
	KindPolicyRoute  Kind = "policy_route"
)

// Kinds lists every object kind in display order.
var Kinds = []Kind{
	KindZone, KindInterface, KindRoute, KindAddress, KindAddressGroup, KindService, KindServiceGroup,
	KindSchedule, KindRule, KindRuleBinding, KindStaticNAT, KindDynamicNAT, KindPolicyRoute,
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
	software        string
	complete        bool
	objects         []Object
	refs            []pendingRef
	counts          map[Kind]int
	networks        []string
	zoneNetworks    map[string][]string
	diagnosticCount int
	diagnostics     []Diagnostic
}

// project flattens the compiled vendor model into the snapshot catalogue.
func project(fw *fm.Firewall) (projection, error) {
	cfg := fw.Config()
	p := projection{software: cfg.Version, complete: structurallyComplete(cfg), counts: map[Kind]int{}}
	var encodeErr error
	add := func(kind Kind, id, name, scope, summary string, disabled bool, record any) {
		if encodeErr != nil {
			return
		}
		detail, err := json.Marshal(record)
		if err != nil {
			encodeErr = fmt.Errorf("firemon: encode %s: %w", kind, err)
			return
		}
		p.objects = append(p.objects, Object{Kind: kind, NativeID: id, Name: cmp.Or(name, id), Scope: scope, Position: p.counts[kind], Summary: summary, Disabled: disabled, Detail: detail, Evidence: encodeEvidence(fw, kind, id, record)})
		p.counts[kind]++
	}
	p.networks, p.zoneNetworks = networkSummary(cfg)
	for _, v := range cfg.Zones {
		add(KindZone, v.Name, v.Name, v.VirtualRouter, strings.Join(p.zoneNetworks[v.Name], ", "), false, v)
	}
	for _, v := range cfg.Interfaces {
		add(KindInterface, v.Name, v.Name, v.VirtualRouter, v.Zone, false, v)
	}
	for i, v := range cfg.Routes {
		add(KindRoute, strconv.Itoa(i+1), cmp.Or(v.Name, v.Destination.String()), v.VirtualRouter, v.Destination.String(), false, v)
	}
	projectNamedObjects(cfg, add)
	for _, v := range cfg.Schedules {
		add(KindSchedule, v.Name, v.Name, "", v.Description, false, v)
	}
	for _, v := range cfg.Rules {
		add(KindRule, v.ID, v.Name, "", v.Action.String(), v.Disabled, v)
	}
	for i, v := range cfg.PolicyBindings {
		add(KindRuleBinding, strconv.Itoa(i+1), v.Policy, v.Zone, v.Interface, false, v)
	}
	for _, v := range cfg.NATRules {
		add(KindDynamicNAT, v.ID, v.Name, v.VirtualRouter, v.Description, v.Disabled, v)
	}
	for _, v := range cfg.StaticMappings {
		add(KindStaticNAT, v.ID, v.Name, v.VirtualRouter, v.Mapped.String(), v.Disabled, v)
	}
	for _, v := range cfg.PolicyRoutes {
		add(KindPolicyRoute, v.Policy+"/"+v.ID, v.ID, v.VirtualRouter, v.Interface, v.Disabled, v)
	}
	if encodeErr != nil {
		return projection{}, encodeErr
	}
	p.indexReferences(fw, cfg)
	for _, d := range cfg.Diagnostics {
		p.issue(Diagnostic{Code: "parser", Line: d.Line, Message: d.Reason})
	}
	for _, d := range fw.Issues() {
		p.issue(Diagnostic{Code: d.Kind.String(), Object: d.Object, Message: d.Reason})
	}
	return p, nil
}

func projectNamedObjects(cfg *fm.Config, add func(kind Kind, id, name, scope, summary string, disabled bool, record any)) {
	for _, v := range cfg.Addresses {
		if !v.Predefined {
			var entries []string
			for _, e := range v.Entries {
				entries = append(entries, e.String())
			}
			add(KindAddress, v.Name, v.Name, "", strings.Join(entries, ", "), false, v)
		}
	}
	for _, v := range cfg.AddressGroups {
		if !v.Predefined {
			add(KindAddressGroup, v.Name, v.Name, "", strings.Join(v.Members, ", "), false, v)
		}
	}
	for _, v := range cfg.Services {
		if !v.Predefined {
			var entries []string
			for _, e := range v.Entries {
				entries = append(entries, e.String())
			}
			add(KindService, v.Name, v.Name, "", strings.Join(entries, ", "), false, v)
		}
	}
	for _, v := range cfg.ServiceGroups {
		if !v.Predefined {
			add(KindServiceGroup, v.Name, v.Name, "", strings.Join(v.Members, ", "), false, v)
		}
	}
}

func (p *projection) issue(d Diagnostic) {
	p.diagnosticCount++
	if len(p.diagnostics) < maxDiagnostics {
		p.diagnostics = append(p.diagnostics, d)
	}
}

func (p *projection) indexReferences(fw *fm.Firewall, cfg *fm.Config) {
	kinds := map[string]Kind{}
	groupKind := map[Kind]Kind{KindAddress: KindAddressGroup, KindAddressGroup: KindAddressGroup, KindService: KindServiceGroup, KindServiceGroup: KindServiceGroup}
	refKinds := map[Kind]fm.ObjectKind{KindAddress: fm.ObjectKindAddress, KindAddressGroup: fm.ObjectKindAddressGroup, KindService: fm.ObjectKindService, KindServiceGroup: fm.ObjectKindServiceGroup, KindSchedule: fm.ObjectKindSchedule}
	sdkRefs := fw.References()
	for _, obj := range p.objects {
		kind, ok := refKinds[obj.Kind]
		if !ok {
			continue
		}
		key := objectKey{obj.Kind, obj.NativeID}
		ns := groupKind[obj.Kind]
		kinds[string(ns)+"/"+obj.NativeID] = obj.Kind
		for _, use := range sdkRefs.Users(fm.ObjectRef{Kind: kind, Name: obj.NativeID}) {
			var from Kind
			switch use.Site {
			case fm.UseSiteInterface:
				from = KindInterface
			case fm.UseSiteGroup:
				from = ns
			case fm.UseSiteStaticNAT:
				from = KindStaticNAT
			case fm.UseSiteDynamicNAT:
				from = KindDynamicNAT
			case fm.UseSitePolicyRoute:
				from = KindPolicyRoute
			case fm.UseSiteUnset, fm.UseSiteRule, fm.UseSiteRoute, fm.UseSiteQoS, fm.UseSiteOther:
				continue
			default:
				continue
			}
			p.refs = append(p.refs, pendingRef{objectKey{from, use.ID}, key, "uses"})
		}
	}
	for _, rule := range cfg.Rules {
		from := objectKey{KindRule, rule.ID}
		link := func(kind Kind, name, role string) {
			if name != "" {
				p.refs = append(p.refs, pendingRef{from, objectKey{kind, name}, role})
			}
		}
		for _, z := range rule.From {
			link(KindZone, z, "from_zone")
		}
		for _, z := range rule.To {
			link(KindZone, z, "to_zone")
		}
		for _, a := range rule.Source {
			link(kinds["address_group/"+a.Name], a.Name, "source")
		}
		for _, a := range rule.Destination {
			link(kinds["address_group/"+a.Name], a.Name, "destination")
		}
		for _, svc := range rule.Services {
			link(kinds["service_group/"+svc], svc, "service")
		}
		link(KindSchedule, rule.Schedule, "schedule")
	}
	for i, rt := range cfg.Routes {
		for _, name := range rt.Objects {
			p.refs = append(p.refs, pendingRef{objectKey{KindRoute, strconv.Itoa(i + 1)}, objectKey{kinds["address_group/"+name], name}, "uses"})
		}
	}
}

// networkSummary excludes the default route from protected network ownership.
func networkSummary(cfg *fm.Config) ([]string, map[string][]string) {
	var networks traffic.AddressSet
	byZone := map[string]traffic.AddressSet{}
	zones := map[string]string{}
	for _, z := range cfg.Zones {
		byZone[z.Name] = traffic.AddressSet{}
	}
	for _, v := range cfg.Interfaces {
		zones[v.Name] = v.Zone
		for _, prefix := range v.Addresses {
			set := traffic.NewAddressSet(prefix.Masked())
			networks = networks.Union(set)
			if v.Zone != "" {
				byZone[v.Zone] = byZone[v.Zone].Union(set)
			}
		}
	}
	for _, r := range cfg.Routes {
		if !r.Destination.IsValid() || r.Discard {
			continue
		}
		set := traffic.NewAddressSet(r.Destination.Masked())
		if r.Destination.Bits() > 0 {
			networks = networks.Union(set)
		}
		if z := zones[r.Interface]; z != "" {
			byZone[z] = byZone[z].Union(set)
		}
	}
	out := make(map[string][]string, len(byZone))
	for k, v := range byZone {
		out[k] = formatRanges(v.Ranges())
	}
	return formatRanges(networks.Ranges()), out
}

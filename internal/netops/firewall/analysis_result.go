package firewall

import (
	"context"
	"maps"
	"slices"

	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// Verdicts of an outcome or a row.
const (
	VerdictAllowed   = "allowed"   // every requested flow is permitted
	VerdictDenied    = "denied"    // no requested flow is permitted
	VerdictPartial   = "partial"   // some flows are permitted, some not
	VerdictUnknown   = "unknown"   // the configuration does not establish the outcome
	VerdictUnlocated = "unlocated" // no firewall in scope sees the traffic
	VerdictInvalid   = "invalid"   // the row does not parse
)

// AnalysisResult is the outcome of every row of an analysis.
type AnalysisResult struct {
	Rows []RowResult `json:"rows"`
}

// RowResult is one row's verdict and what each firewall decides.
type RowResult struct {
	NormalizedRow

	Verdict  string    `json:"verdict"`
	Outcomes []Outcome `json:"outcomes"`
	Issues   []Issue   `json:"issues"`
}

// Path says how firemon placed traffic on a firewall: established by
// routing, or a candidate ingress that motor's reverse-path check accepts
// (reverse_path) or rejects (unrouted).
const (
	PathEstablished = "established"
	PathReverse     = "reverse_path"
	PathUnrouted    = "unrouted"
)

// Outcome is one firewall's policy decision for part of a row's traffic.
// Hits outside the instance's protection scope, or on an unrouted path,
// are kept but do not count toward the row's verdict.
type Outcome struct {
	InstanceID   int64     `json:"instanceId"`
	InstanceName string    `json:"instanceName"`
	SnapshotID   int64     `json:"snapshotId"`
	View         string    `json:"view"`
	Conditional  bool      `json:"conditional"`
	InScope      bool      `json:"inScope"`
	Path         string    `json:"path"`
	Scope        string    `json:"scope"`
	FromZone     string    `json:"fromZone"`
	ToZone       string    `json:"toZone"`
	Verdict      string    `json:"verdict"`
	Traffic      []string  `json:"traffic"`
	Allowed      []string  `json:"allowed"`
	Denied       []string  `json:"denied"`
	Unmatched    []string  `json:"unmatched"`
	Unknown      []string  `json:"unknown"`
	Rules        []RuleHit `json:"rules"`
	NAT          *NATView  `json:"nat,omitempty"`
}

// RuleHit is a rule that matched part of the traffic.
type RuleHit struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Action        string `json:"action"`
	Disabled      bool   `json:"disabled"`
	ScheduleState string `json:"scheduleState"`
}

// NATView is the translation the traffic undergoes.
type NATView struct {
	Original           []string `json:"original"`
	Translated         []string `json:"translated"`
	Exact              bool     `json:"exact"`
	PossibleAllocation bool     `json:"possibleAllocation"`
}

// Issue is something the analysis could not establish.
type Issue struct {
	PolicyContextID int64    `json:"policyContextId,omitempty"`
	InstanceID      int64    `json:"instanceId,omitempty"`
	Stage           string   `json:"stage"`
	Code            string   `json:"code"`
	Message         string   `json:"message,omitempty"`
	Traffic         []string `json:"traffic,omitempty"`
}

// Summary counts rows by verdict.
type Summary struct {
	Rows      int `json:"rows"`
	Allowed   int `json:"allowed"`
	Denied    int `json:"denied"`
	Partial   int `json:"partial"`
	Unknown   int `json:"unknown"`
	Unlocated int `json:"unlocated"`
	Invalid   int `json:"invalid"`
}

// designInput is one in-scope policy view whose traffic is not yet fully
// permitted, kept so a draft can be designed for it.
type designInput struct {
	RowKey      string `json:"rowKey"`
	InstanceID  int64  `json:"instanceId"`
	SnapshotID  int64  `json:"snapshotId"`
	FromZone    string `json:"fromZone"`
	ToZone      string `json:"toZone"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Service     string `json:"service"`
}

func evaluateRows(ctx context.Context, rows []Row, i *inventory) ([]RowResult, []designInput, error) {
	out := make([]RowResult, 0, len(rows))
	var gaps []designInput
	for _, r := range rows {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		rr, inputs, err := i.evaluate(r)
		if err != nil {
			return nil, nil, err
		}
		out = append(out, rr)
		gaps = append(gaps, inputs...)
	}
	return out, gaps, nil
}
func verdict(v query.Verdict) string {
	switch v {
	case query.VerdictAllowed:
		return VerdictAllowed
	case query.VerdictDenied:
		return VerdictDenied
	case query.VerdictPartial:
		return VerdictPartial
	case query.VerdictUnset:
		return VerdictUnlocated
	case query.VerdictIndeterminate:
		return VerdictUnknown
	default:
		return VerdictUnknown
	}
}
func (i *inventory) evaluate(row Row) (RowResult, []designInput, error) {
	n, req := parseRequest(row)
	result := RowResult{NormalizedRow: n, Outcomes: []Outcome{}, Issues: []Issue{}}
	if n.Status != "ok" {
		result.Verdict = VerdictInvalid
		return result, nil, nil
	}
	trace, err := i.native.Locate(req)
	if err != nil {
		return result, nil, err
	}
	block := func(id int64, code string) {
		result.Issues = append(result.Issues, Issue{InstanceID: id, Stage: "locate", Code: code})
	}
	result.Issues = i.evidenceIssues()
	if len(trace.Ambiguous) > 0 {
		block(0, "ambiguous_ownership")
	}
	if len(trace.ZonesNeeded) > 0 {
		block(0, "zones_required")
	}
	if len(trace.Crossings) > 0 && (!trace.Excluded.Src.IsEmpty() || !trace.Excluded.Dst.IsEmpty()) {
		block(0, "partially_unlocated")
	}
	var gaps []designInput
	allow, deny, unknown := false, false, false
	for _, cross := range trace.Crossings {
		id := instanceOf(cross.Firewall)
		if cross.Incomplete || !cross.Unrouted.IsEmpty() {
			block(id, "incomplete_path")
		}
		for _, p := range cross.Paths {
			oc, translated := i.pathOutcome(id, p)
			result.Outcomes = append(result.Outcomes, oc)
			if !oc.InScope {
				continue
			}
			switch oc.Verdict {
			case VerdictAllowed:
				allow = true
			case VerdictDenied:
				deny = true
			case VerdictPartial:
				allow, deny = true, true
			default:
				unknown = true
			}
			if oc.Verdict != VerdictPartial && oc.Verdict != VerdictDenied {
				continue
			}
			if translated || len(req.DstDomains) > 0 || len(req.Applications) > 0 || p.From == "" || p.To == "" {
				result.Issues = append(result.Issues, Issue{InstanceID: id, Stage: "design", Code: "native_policy_mapping_required"})
				continue
			}
			gaps = i.appendPathGaps(gaps, &result, row.Key, id, p)
		}
	}
	result.Verdict = rowVerdict(result.Issues, allow, deny, unknown)
	if unknown || len(result.Issues) > 0 {
		return result, nil, nil
	}
	return result, gaps, nil
}

func (i *inventory) evidenceIssues() []Issue {
	out := make([]Issue, 0, len(i.incomplete)+len(i.unavailable))
	for _, id := range i.incomplete {
		out = append(out, Issue{InstanceID: id, Stage: "locate", Code: "snapshot_incomplete"})
	}
	for _, id := range slices.Sorted(maps.Keys(i.unavailable)) {
		out = append(out, Issue{PolicyContextID: id, Stage: "locate", Code: i.unavailable[id]})
	}
	return out
}

func rowVerdict(issues []Issue, allow, deny, unknown bool) string {
	for _, issue := range issues {
		if issue.Stage == "locate" {
			return VerdictUnknown
		}
	}
	switch {
	case unknown:
		return VerdictUnknown
	case allow && deny:
		return VerdictPartial
	case allow:
		return VerdictAllowed
	case deny:
		return VerdictDenied
	default:
		return VerdictUnlocated
	}
}

func (i *inventory) pathOutcome(id int64, p query.Path) (Outcome, bool) {
	sc := i.scopes[id]
	oc := Outcome{InstanceID: id, InstanceName: i.names[id], SnapshotID: i.basis[id], View: "wire", FromZone: p.From, ToZone: p.To, Scope: sc.origin, Path: PathEstablished, Verdict: verdict(p.Verdict), Traffic: []string{p.Original.String()}, Rules: []RuleHit{},
		Allowed: formatTraffic(p.Region(query.OutcomePermit)), Denied: formatTraffic(p.Region(query.OutcomeDeny)), Unmatched: formatTraffic(p.Region(query.OutcomeDefault)), Unknown: formatTraffic(p.Region(query.OutcomeUnknown))}
	oc.InScope = sc.all || sc.zones[p.From] || sc.zones[p.To] || sc.networks.Overlaps(p.Original.Src) || sc.networks.Overlaps(p.Original.Dst)
	oc.Conditional = len(p.Conditions) > 0
	translated := p.DestinationNAT != nil || len(p.SourceNAT) > 0
	if translated || len(p.NATUncertain) > 0 {
		oc.NAT = natView(p)
	}
	seen := map[string]bool{}
	for _, decision := range p.Decisions {
		for _, rule := range append(decision.Deciders(), decision.Rule) {
			if rule == nil || seen[rule.ID()] {
				continue
			}
			seen[rule.ID()] = true
			oc.Rules = append(oc.Rules, RuleHit{ID: rule.ID(), Name: rule.Spec().Name, Action: rule.Action().String(), Disabled: rule.Spec().Disabled})
		}
	}
	if p.Incomplete || oc.Conditional || len(p.NATUncertain) > 0 {
		oc.Verdict = VerdictUnknown
	}
	return oc, translated
}

func (i *inventory) appendPathGaps(gaps []designInput, result *RowResult, key string, id int64, p query.Path) []designInput {
	sc := i.scopes[id]
	for _, kind := range []query.Outcome{query.OutcomeDeny, query.OutcomeDefault} {
		for _, space := range p.Region(kind).Spaces() {
			if !sc.all && !sc.zones[p.From] && !sc.zones[p.To] && !sc.networks.ContainsSet(space.Src) && !sc.networks.ContainsSet(space.Dst) {
				result.Issues = append(result.Issues, Issue{InstanceID: id, Stage: "locate", Code: "partial_scope"})
				continue
			}
			gaps = append(gaps, designInput{key, id, i.basis[id], p.From, p.To, space.Src.String(), space.Dst.String(), space.Service.String()})
		}
	}
	return gaps
}

// natView displays compiled translation candidates. A dynamic allocation or
// uncertain rule cannot establish an exact translated endpoint.
func natView(p query.Path) *NATView {
	n := &NATView{Original: []string{p.Original.String()}, Translated: []string{}}
	if len(p.NATUncertain) > 0 {
		return n
	}
	base := p.Original
	n.Exact = true
	if h := p.DestinationNAT; h != nil {
		if h.Translated.IsEmpty() {
			n.Exact = false
			return n
		}
		base.Dst = h.Translated
		if h.Rule != nil {
			n.Exact = false
		}
	}
	if len(p.SourceNAT) == 0 {
		n.Translated = append(n.Translated, base.String())
		return n
	}
	rest := traffic.NewRegion(base)
	for _, h := range p.SourceNAT {
		if h.Rule != nil {
			n.PossibleAllocation = true
			n.Exact = false
		}
		if h.Translated.IsEmpty() {
			n.Exact = false
			continue
		}
		for _, space := range h.Space.Spaces() {
			space.Src = space.Src.Intersect(p.Original.Src)
			if p.DestinationNAT != nil {
				space.Dst = base.Dst
			}
			for _, part := range rest.Intersect(space).Spaces() {
				rest = rest.Subtract(part)
				part.Src = h.Translated
				n.Translated = append(n.Translated, part.String())
			}
		}
	}
	n.Translated = append(n.Translated, formatTraffic(rest)...)
	return n
}
func summarize(rows []RowResult) Summary {
	s := Summary{Rows: len(rows)}
	for _, r := range rows {
		switch r.Verdict {
		case VerdictAllowed:
			s.Allowed++
		case VerdictDenied:
			s.Denied++
		case VerdictPartial:
			s.Partial++
		case VerdictUnlocated:
			s.Unlocated++
		case VerdictInvalid:
			s.Invalid++
		default:
			s.Unknown++
		}
	}
	return s
}

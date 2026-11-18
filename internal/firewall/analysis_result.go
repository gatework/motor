package firewall

import (
	"github.com/gatework/firemon/flow"
	"github.com/gatework/firemon/operations"
	"github.com/gatework/firemon/policy"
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
	InstanceID int64    `json:"instanceId,omitempty"`
	Stage      string   `json:"stage"`
	Code       string   `json:"code"`
	Message    string   `json:"message,omitempty"`
	Traffic    []string `json:"traffic,omitempty"`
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
	RowKey   string               `json:"rowKey"`
	Device   string               `json:"device"`
	Revision string               `json:"revision"`
	Scope    string               `json:"scope"`
	RuleSet  string               `json:"ruleSet"`
	FromZone string               `json:"fromZone"`
	ToZone   string               `json:"toZone"`
	Regions  []flow.TrafficRegion `json:"regions"`
}

// condense turns firemon's report for rows into motor's result and the
// design inputs of its gaps.
func condense(rows []Row, report operations.BatchReport, inv *inventory) ([]RowResult, []designInput) {
	out := make([]RowResult, 0, len(rows))
	var design []designInput
	for i, in := range report.Inputs {
		rr := RowResult{NormalizedRow: normalizedRow(rows[i], in), Outcomes: []Outcome{}, Issues: []Issue{}}
		for _, o := range in.Outcomes {
			oc := outcome(o, inv)
			rr.Outcomes = append(rr.Outcomes, oc)
			if counts(oc) && (oc.Verdict == VerdictDenied || oc.Verdict == VerdictPartial) {
				design = append(design, gaps(rows[i].Key, o)...)
			}
		}
		for _, is := range report.Issues {
			if is.Input == i {
				rr.Issues = append(rr.Issues, Issue{
					InstanceID: instanceOf(is.Device), Stage: is.Stage, Code: is.Code, Message: is.Message,
					Traffic: formatTraffic(is.Traffic.Regions()),
				})
			}
		}
		rr.Verdict = rowVerdict(rr)
		out = append(out, rr)
	}
	return out, design
}

func outcome(o operations.TargetOutcome, inv *inventory) Outcome {
	id := instanceOf(o.Device)
	oc := Outcome{
		InstanceID: id, InstanceName: inv.names[id], SnapshotID: inv.basis[id], View: o.TrafficView,
		Conditional: o.Conditional, Traffic: formatTraffic(o.Wire.Regions()),
		Allowed: formatTraffic(o.Policy.Allowed.Regions()), Denied: formatTraffic(o.Policy.Denied.Regions()),
		Unmatched: formatTraffic(o.Policy.Unmatched.Regions()), Unknown: formatTraffic(o.Policy.Unknown.Regions()),
		Rules: []RuleHit{}, Verdict: policyVerdict(o.Policy),
	}
	if len(o.NativeRequests) > 0 {
		q := o.NativeRequests[0]
		oc.Scope, oc.FromZone, oc.ToZone = q.Scope, string(q.FromZone), string(q.ToZone)
	}
	for _, m := range o.Matches {
		oc.Rules = append(oc.Rules, RuleHit{
			ID: string(m.Rule), Name: m.Name, Action: actionName(m.Action), Disabled: m.Disabled, ScheduleState: m.ScheduleState,
		})
	}
	if !o.NAT.Translated.Empty() {
		oc.NAT = &NATView{
			Original: formatTraffic(o.NAT.Original.Regions()), Translated: formatTraffic(o.NAT.Translated.Regions()),
			Exact: o.NAT.Exact, PossibleAllocation: o.NAT.PossibleAllocation,
		}
	}
	oc.InScope = inScope(inv.scopes[id], o)
	oc.Path = path(inv.zones[id], oc.FromZone, o)
	return oc
}

// counts reports whether an outcome contributes to its row's verdict.
func counts(o Outcome) bool { return o.InScope && o.Path != PathUnrouted }

func path(zones map[string][]flow.AddressRange, from string, o operations.TargetOutcome) string {
	if !o.Conditional {
		return PathEstablished
	}
	if from == "" {
		return PathReverse
	}
	for _, r := range o.Wire.Regions() {
		if reversePath(zones, from, r.Source) {
			return PathReverse
		}
	}
	return PathUnrouted
}

// inScope reports whether a hit touches what the instance protects.
func inScope(sc scope, o operations.TargetOutcome) bool {
	if sc.all {
		return true
	}
	for _, q := range o.NativeRequests {
		if sc.zones[string(q.FromZone)] || sc.zones[string(q.ToZone)] {
			return true
		}
	}
	for _, r := range o.Wire.Regions() {
		src, _ := flow.NewAddressSet(r.Source)
		dst, _ := flow.NewAddressSet(r.Destination)
		if !sc.networks.Intersection(src).Empty() || !sc.networks.Intersection(dst).Empty() {
			return true
		}
	}
	return false
}

func policyVerdict(r policy.Result) string {
	allowed := !r.Allowed.Empty()
	blocked := !r.Denied.Empty() || !r.Unmatched.Empty()
	switch {
	case !r.Unknown.Empty():
		return VerdictUnknown
	case allowed && blocked:
		return VerdictPartial
	case allowed:
		return VerdictAllowed
	case blocked:
		return VerdictDenied
	}
	return VerdictUnknown
}

func rowVerdict(r RowResult) string {
	if r.Status != "ok" {
		return VerdictInvalid
	}
	seen := map[string]bool{}
	for _, o := range r.Outcomes {
		if counts(o) {
			seen[o.Verdict] = true
		}
	}
	switch {
	case len(seen) == 0:
		return VerdictUnlocated
	case seen[VerdictUnknown]:
		return VerdictUnknown
	case len(seen) == 1 && seen[VerdictAllowed]:
		return VerdictAllowed
	case len(seen) == 1 && seen[VerdictDenied]:
		return VerdictDenied
	}
	return VerdictPartial
}

// gaps returns the policy views of o whose traffic is denied or unmatched.
func gaps(key string, o operations.TargetOutcome) []designInput {
	limit := policy.Limits{}.WithDefaults().MaxRegions
	missing, err := o.Policy.Denied.Union(o.Policy.Unmatched, limit)
	if err != nil || missing.Empty() {
		return nil
	}
	var out []designInput
	for _, q := range o.NativeRequests {
		part, err := q.Traffic.Intersection(missing, limit)
		if err != nil || part.Empty() || q.FromZone == "" || q.ToZone == "" {
			continue
		}
		out = append(out, designInput{
			RowKey: key, Device: o.Device, Revision: o.Revision, Scope: q.Scope, RuleSet: q.RuleSet,
			FromZone: string(q.FromZone), ToZone: string(q.ToZone), Regions: part.Regions(),
		})
	}
	return out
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

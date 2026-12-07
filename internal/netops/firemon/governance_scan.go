package firemon

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	fm "github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// riskLifecycleInput contains the configuration read by the server when it accepted the job.
type riskLifecycleInput struct {
	LifecycleInput
	RiskSettings *RiskSettings `json:"riskSettings,omitempty"`
}

// RiskFinding records a declaration in its immutable snapshot and exact known traffic.
type RiskFinding struct {
	ObjectID       int64           `json:"objectId,omitempty"`
	ControlID      string          `json:"controlId"`
	ControlVersion int64           `json:"controlVersion"`
	RuleID         string          `json:"ruleId"`
	Name           string          `json:"name"`
	Position       int             `json:"position"`
	From           []string        `json:"from"`
	To             []string        `json:"to"`
	Action         string          `json:"action"`
	Fingerprint    string          `json:"fingerprint"`
	Raw            *traffic.Space  `json:"raw,omitempty"`
	Reasons        []string        `json:"reasons,omitempty"`
	Remaining      []traffic.Space `json:"remaining,omitempty"`
	ExceptionIDs   []int64         `json:"exceptionIds,omitempty"`
	Status         string          `json:"status"`
}

type riskReport struct {
	Baseline  string        `json:"baseline"`
	Version   int64         `json:"version"`
	Findings  []RiskFinding `json:"findings"`
	Truncated bool          `json:"truncated"`
}

// Governance checks describe configured rule scopes, not an end-to-end reachability verdict.
func scanRisk(ctx context.Context, fw *fm.Firewall, config RiskSettings) (riskReport, error) {
	report := riskReport{Baseline: fw.Fingerprint(), Version: config.Version, Findings: []RiskFinding{}}
	ports, err := riskPortServices(config.Ports)
	if err != nil {
		return report, err
	}
	rules := fw.Rules()
	for _, control := range config.Controls {
		if !control.Enabled {
			continue
		}
		check, err := control.checkSpace(ports)
		if err != nil {
			return report, err
		}
		for _, rule := range rules {
			if err := ctx.Err(); err != nil {
				return report, err
			}
			f, ok := checkRiskRule(rule, control, check)
			if !ok {
				continue
			}
			if len(report.Findings) >= 5000 {
				report.Truncated = true
				return report, nil
			}
			report.Findings = append(report.Findings, f)
		}
	}
	return report, nil
}

func checkRiskRule(rule *fm.SecurityRule, c RiskControl, check traffic.Space) (RiskFinding, bool) {
	from, to := rule.Zones()
	f := RiskFinding{ControlID: c.ID, ControlVersion: c.Version, RuleID: rule.ID(), Name: cmp.Or(rule.Spec().Name, rule.ID()),
		Position: rule.RuleNumber(), From: from, To: to, Action: rule.Action().String()}
	if rule.Ignored() || (c.Action != "any" && c.Action != f.Action) || !matchesRiskZones(rule, c) {
		return f, false
	}
	if c.Kind == "unresolved" && rule.Decidable() {
		return f, false
	}
	if c.Kind == "ports" && rule.Match().Service.IsAny() && !c.IncludeAnyService {
		return f, false
	}
	if !rule.Bound().Overlaps(check) {
		return f, false
	}
	for _, issue := range rule.Issues() {
		f.Reasons = append(f.Reasons, issue.String())
	}
	if c.Kind == "ports" {
		if certain, ok := rule.Certain(); ok {
			hit := certain.Intersect(check)
			if !hit.IsEmpty() {
				f.Raw = &hit
			}
		}
	}
	if f.Raw == nil && len(f.Reasons) == 0 {
		return f, false
	}
	f.Fingerprint = hashOf(struct {
		Spec         fm.SecurityRuleSpec
		Position     int
		Match, Bound traffic.Space
	}{rule.Spec(), f.Position, rule.Match(), rule.Bound()})
	return f, true
}

func matchesRiskZones(r *fm.SecurityRule, c RiskControl) bool {
	from, to := r.Zones()
	left, right := zoneIntersection(from, c.FromZones), zoneIntersection(to, c.ToZones)
	for _, a := range left {
		for _, b := range right {
			if r.Scope().Allows(a, b) {
				return true
			}
		}
	}
	return false
}

// An empty string represents the unrestricted side of a vendor rule.
func zoneIntersection(rule, filter []string) []string {
	if slices.Contains(filter, "*") {
		if len(rule) == 0 {
			return []string{""}
		}
		return rule
	}
	if len(rule) == 0 {
		return filter
	}
	result := make([]string, 0, len(filter))
	for _, v := range filter {
		if slices.Contains(rule, v) {
			result = append(result, v)
		}
	}
	return result
}

// Attach catalogue IDs only when both native identity and rule order agree.
func (r *Runner) indexRiskRules(ctx context.Context, snapshotID int64, findings []RiskFinding) error {
	if len(findings) == 0 {
		return nil
	}
	var rows []Object
	err := r.svc.db.WithContext(ctx).Select("id", "position", "native_id").Where("snapshot_id = ? AND kind = ?", snapshotID, KindRule).Find(&rows).Error
	if err != nil {
		return fmt.Errorf("firemon: index risk rules: %w", err)
	}
	byPosition := make(map[int]Object, len(rows))
	for _, row := range rows {
		byPosition[row.Position+1] = row
	}
	for i, f := range findings {
		if obj, ok := byPosition[f.Position]; ok && obj.NativeID == f.RuleID {
			findings[i].ObjectID = obj.ID
		}
	}
	return nil
}

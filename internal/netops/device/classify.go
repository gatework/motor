package device

import (
	"regexp"
	"strings"
)

// Classification is the role and type inferred from a device name.
type Classification struct {
	Role string
	Type string
}

type classRule struct {
	pattern *regexp.Regexp
	class   Classification
}

// Classifier infers role and type from the naming convention, where a
// segment such as "CSW01" or "FW" names the device's function.
type Classifier struct {
	rules []classRule
}

// NewClassifier returns the classifier for the standard naming prefixes.
func NewClassifier() Classifier {
	prefixes := []struct {
		prefix string
		class  Classification
	}{
		{"CSW", Classification{"core_switch", "switch"}},
		{"ASW", Classification{"aggregate_switch", "switch"}},
		{"PSW", Classification{"poe_switch", "switch"}},
		{"SW", Classification{"access_switch", "switch"}},
		{"LEF", Classification{"leaf_switch", "switch"}},
		{"BDR", Classification{"border_switch", "switch"}},
		{"SPN", Classification{"spine_switch", "switch"}},
		{"FW", Classification{"firewall", "firewall"}},
		{"LB", Classification{"load_balancer", "load_balancer"}},
		{"WLC", Classification{"wireless_controller", "wireless_controller"}},
		{"AP", Classification{"wireless_ap", "wireless_ap"}},
	}
	rules := make([]classRule, 0, len(prefixes))
	for _, p := range prefixes {
		rules = append(rules, classRule{
			pattern: regexp.MustCompile(`(?i)(?:^|-)` + p.prefix + `[0-9]*(?:$|-)`),
			class:   p.class,
		})
	}
	return Classifier{rules: rules}
}

// Classify returns the first matching classification, or "other".
func (c Classifier) Classify(name string) Classification {
	for _, r := range c.rules {
		if r.pattern.MatchString(name) {
			return r.class
		}
	}
	return Classification{Role: "other", Type: "other"}
}

// matchGroup returns the first enabled group whose marker occurs in name,
// in position order. A disabled group keeps devices already in it.
func matchGroup(groups []Group, name string, current *int64) *int64 {
	lower := strings.ToLower(name)
	for _, g := range groups {
		if g.Marker == "" || !strings.Contains(lower, strings.ToLower(g.Marker)) {
			continue
		}
		if !g.Enabled && (current == nil || *current != g.ID) {
			return nil
		}
		id := g.ID
		return &id
	}
	return nil
}

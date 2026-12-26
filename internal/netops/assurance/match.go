package assurance

import (
	"context"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/gatework/go-zabbix"
)

// The candidate limit is a completeness probe. A truncated search cannot
// establish uniqueness, even if the first page has one match.
const candidateLimit = 2000

var (
	itemKey        = regexp.MustCompile(`^net\.if\.(in|out|status)\[(if(?:HC)?(?:In|Out)Octets|ifOperStatus)\.([1-9][0-9]*)\]$`)
	interfaceLabel = regexp.MustCompile(`(?i)^interface\s+([^(:]+)(?:\(|:)`)
	monitorID      = regexp.MustCompile(`^[1-9][0-9]{0,31}$`)
)

// match accepts only a single SNMP endpoint and a coherent trio of IF-MIB
// items inherited from an allowed template. A manual binding takes priority
// in the caller. Never guess between duplicate or truncated candidates.
func match(ctx context.Context, client *zabbix.Client, ip, port string, rules []string) (Binding, error) {
	port = canonical(port)
	if client == nil || port == "" {
		return Binding{}, errBinding
	}
	host, ambiguous, err := snmpHost(ctx, client, ip, "")
	if ambiguous {
		return Binding{State: "ambiguous"}, nil
	}
	if err != nil || host == "" {
		return Binding{}, err
	}
	rows, err := client.Item().Get(ctx, zabbix.ItemGetParams{
		HostIDs: []zabbix.HostID{host}, Search: zabbix.Search{"key_": zabbix.Text("net.if.")},
		StartSearch: true, Limit: candidateLimit + 1,
		Output:              zabbix.Fields("itemid", "hostid", "name", "key_", "units", "value_type", "status"),
		SelectTags:          zabbix.Fields("tag", "value"),
		SelectDiscoveryData: zabbix.Fields("parent_itemid", "status"),
		SelectDiscoveryRule: zabbix.Fields("itemid", "hostid", "templateid", "status", "state"),
	})
	if err != nil {
		return Binding{}, err
	}
	result, parent := chooseBinding(host, port, rows, rules...)
	if parent == "" {
		return result, nil
	}
	template, err := ruleTemplate(ctx, client, parent)
	if err != nil {
		return Binding{}, err
	}
	if !allowedTemplate(template, rules) {
		return Binding{}, nil
	}
	result.Template = template
	return result, nil
}

// A bare technical template name selects a custom allowlist. tag=<key>
// adds a site-specific label for canonical port names, never a key pattern
// or a substring match. A label alone leaves the template defaults in force.
func allowedTemplate(template string, rules []string) bool {
	if template == "" {
		return false
	}
	custom := false
	for _, rule := range rules {
		if strings.HasPrefix(rule, "tag=") {
			continue
		}
		custom = true
		if rule == template {
			return true
		}
	}
	return !custom && slices.Contains([]string{"Cisco Nexus by SNMP", "IF-MIB by SNMP", "IF-MIB"}, template)
}

// Re-read the governing template for automatic bindings, including after a
// configuration change. A manual binding still needs coherent item ownership.
func validateBinding(ctx context.Context, c *zabbix.Client, b Binding, obs zabbix.Observation, rules []string) error {
	if err := validateItems(b.HostID, b.Port, b.Items, obs, rules...); err != nil {
		return err
	}
	if b.State != "automatic" {
		return nil
	}
	if c == nil || len(b.Items) != 3 || !allowedTemplate(b.Template, rules) {
		return errBinding
	}
	var parent zabbix.DiscoveryRuleID
	for _, row := range obs.Items {
		rule := row.DiscoveryRule.Value
		if rule == nil || !monitorID.MatchString(string(rule.TemplateID)) || parent != "" && rule.TemplateID != parent {
			return errBinding
		}
		parent = rule.TemplateID
	}
	actual, err := ruleTemplate(ctx, c, parent)
	if err != nil {
		return err
	}
	if actual != b.Template {
		return errBinding
	}
	return nil
}

// First resolve the management address. Then query every SNMP endpoint
// on that host without an address or useip filter. A second device can
// share the same host and port name. Two rows suffice to reject a match.
func snmpHost(ctx context.Context, c *zabbix.Client, ip, hostID string) (zabbix.HostID, bool, error) {
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() {
		return "", false, errBinding
	}
	p := zabbix.HostInterfaceGetParams{
		Output: zabbix.Fields("hostid", "interfaceid", "ip", "type", "useip"),
		Filter: zabbix.Filter{"type": zabbix.Scalar(2), "ip": zabbix.Scalar(addr.String()), "useip": zabbix.Scalar(1)},
		Limit:  2,
	}
	if hostID != "" {
		p.HostIDs = []zabbix.HostID{zabbix.HostID(hostID)}
	}
	rows, err := c.HostInterface().Get(ctx, p)
	if err != nil || len(rows) == 0 {
		return "", false, err
	}
	if len(rows) != 1 {
		return "", true, nil
	}
	endpoint := rows[0]
	if !atAddress(endpoint, addr) || hostID != "" && string(endpoint.HostID) != hostID {
		return "", false, errBinding
	}
	p.HostIDs = []zabbix.HostID{endpoint.HostID}
	p.Filter = zabbix.Filter{"type": zabbix.Scalar(2)}
	all, err := c.HostInterface().Get(ctx, p)
	if err != nil {
		return "", false, err
	}
	if len(all) != 1 || all[0].HostID != endpoint.HostID || all[0].InterfaceID != endpoint.InterfaceID || !atAddress(all[0], addr) {
		return "", true, nil
	}
	return endpoint.HostID, false, nil
}

func atAddress(row zabbix.HostInterface, expected netip.Addr) bool {
	actual, err := netip.ParseAddr(row.IP)
	return err == nil && actual == expected && row.Type == "2" && row.UseIP == "1" && monitorID.MatchString(string(row.HostID))
}

func validateHost(ctx context.Context, c *zabbix.Client, ip, hostID string) error {
	if c == nil || !monitorID.MatchString(hostID) {
		return errBinding
	}
	host, ambiguous, err := snmpHost(ctx, c, ip, hostID)
	if err != nil {
		return err
	}
	if ambiguous || string(host) != hostID {
		return errBinding
	}
	return nil
}

// Resolve the inherited discovery rule itself. Another trusted template
// linked to the same host cannot vouch for unrelated items.
func ruleTemplate(ctx context.Context, c *zabbix.Client, id zabbix.DiscoveryRuleID) (string, error) {
	rows, err := c.DiscoveryRule().Get(ctx, zabbix.DiscoveryRuleGetParams{
		ItemIDs: []zabbix.DiscoveryRuleID{id}, Templated: new(true), Output: zabbix.Fields("itemid", "hostid"), Limit: 2,
	})
	if err != nil || len(rows) == 0 {
		return "", err
	}
	if len(rows) != 1 || rows[0].ItemID != id || !monitorID.MatchString(string(rows[0].HostID)) {
		return "", errBinding
	}
	templateID := zabbix.TemplateID(rows[0].HostID)
	templates, err := c.Template().Get(ctx, zabbix.TemplateGetParams{
		TemplateIDs: []zabbix.TemplateID{templateID}, Output: zabbix.Fields("templateid", "host"), Limit: 2,
	})
	if err != nil || len(templates) == 0 {
		return "", err
	}
	if len(templates) != 1 || templates[0].TemplateID != templateID {
		return "", errBinding
	}
	return templates[0].Host, nil
}

func chooseBinding(host zabbix.HostID, port string, rows []zabbix.Item, rules ...string) (Binding, zabbix.DiscoveryRuleID) {
	ambiguous := Binding{State: "ambiguous"}
	if len(rows) > candidateLimit {
		return ambiguous, ""
	}
	items := make(map[string]string, 3)
	var parent zabbix.DiscoveryRuleID
	var candidates []zabbix.Item
	for _, row := range rows {
		role, _ := itemRole(row)
		if role == "" || !matchesPort(row, port, rules) {
			continue
		}
		if _, exists := items[role]; exists {
			return ambiguous, ""
		}
		rule := row.DiscoveryRule.Value
		if rule == nil || row.DiscoveryData.Value == nil || !monitorID.MatchString(string(rule.TemplateID)) {
			return Binding{}, ""
		}
		if parent != "" && rule.TemplateID != parent {
			return ambiguous, ""
		}
		parent = rule.TemplateID
		items[role] = string(row.ItemID)
		candidates = append(candidates, row)
	}
	if len(items) != 3 {
		return Binding{}, ""
	}
	obs := zabbix.Observation{Host: zabbix.Host{HostID: host}, Items: candidates}
	if validateItems(string(host), port, items, obs, rules...) != nil {
		return ambiguous, ""
	}
	return Binding{HostID: string(host), Port: port, Items: items, State: "automatic"}, parent
}

// validateItems also checks explicit selections. The operator may select
// fewer roles, but cannot repurpose a rate as a status, combine unrelated
// interfaces or rely on the host's SNMP connection ID as a switch port.
func validateItems(hostID, port string, items map[string]string, obs zabbix.Observation, rules ...string) error {
	port = canonical(port)
	if port == "" || !monitorID.MatchString(hostID) || string(obs.Host.HostID) != hostID || len(items) == 0 || len(items) != len(obs.Items) {
		return errBinding
	}
	seen := make(map[zabbix.ItemID]bool)
	var index string
	var owner zabbix.DiscoveryRuleID
	for i, row := range obs.Items {
		role, n := itemRole(row)
		if role == "" || !monitorID.MatchString(string(row.ItemID)) || seen[row.ItemID] || items[role] != string(row.ItemID) ||
			row.HostID != obs.Host.HostID || !matchesPort(row, port, rules) || (i > 0 && n != index) {
			return errBinding
		}
		rule, ok := itemOwner(row)
		if !ok || (i > 0 && rule != owner) {
			return errBinding
		}
		seen[row.ItemID] = true
		index = n
		owner = rule
	}
	return nil
}

func itemOwner(row zabbix.Item) (zabbix.DiscoveryRuleID, bool) {
	rule, d := row.DiscoveryRule.Value, row.DiscoveryData.Value
	if rule == nil && d == nil {
		return "", row.Flags != "4"
	}
	if rule == nil || d == nil || !monitorID.MatchString(string(d.ParentItemID)) || d.Status != "0" ||
		!monitorID.MatchString(string(rule.ItemID)) || rule.HostID != row.HostID || rule.Status != "0" || rule.State != "0" {
		return "", false
	}
	return rule.ItemID, true
}

func itemRole(row zabbix.Item) (string, string) {
	key := itemKey.FindStringSubmatch(row.Key)
	if key == nil || row.Status != "0" {
		return "", ""
	}
	if key[1] == "status" && key[2] == "ifOperStatus" && row.ValueType == "3" && row.Units == "" {
		return "status", key[3]
	}
	if (row.ValueType != "0" && row.ValueType != "3") || !zabbix.RateUnit(row.Units).Valid() {
		return "", ""
	}
	if (key[1] == "in" && (key[2] == "ifHCInOctets" || key[2] == "ifInOctets")) ||
		(key[1] == "out" && (key[2] == "ifHCOutOctets" || key[2] == "ifOutOctets")) {
		return key[1], key[3]
	}
	return "", ""
}

func portTag(key string, rules []string) bool {
	if strings.EqualFold(key, "interface") || strings.EqualFold(key, "ifname") {
		return true
	}
	for _, rule := range rules {
		if name, ok := strings.CutPrefix(rule, "tag="); ok && name != "" && strings.EqualFold(key, name) {
			return true
		}
	}
	return false
}

func matchesPort(row zabbix.Item, port string, rules []string) bool {
	matched := false
	for _, tag := range row.Tags {
		if portTag(tag.Tag, rules) {
			if canonical(tag.Value) != port {
				return false
			}
			matched = true
		}
	}
	if fields := interfaceLabel.FindStringSubmatch(row.Name); fields != nil {
		return canonical(fields[1]) == port
	}
	return matched
}

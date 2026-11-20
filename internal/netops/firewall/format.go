package firewall

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	fm "github.com/gatework/firemon"
	"github.com/gatework/firemon/flow"
)

var protocolNames = map[uint16]string{1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6"}

var actionNames = map[fm.Action]string{
	fm.UnknownAction: "unknown", fm.Permit: "permit", fm.Deny: "deny", fm.Reject: "reject", fm.Drop: "drop",
	fm.ResetClient: "reset_client", fm.ResetServer: "reset_server", fm.ResetBoth: "reset_both",
}

// actionName returns the lowercase name of a policy action.
func actionName(a fm.Action) string {
	if n, ok := actionNames[a]; ok {
		return n
	}
	return "unknown"
}

// formatRange writes a range as an address, a prefix when it is exactly
// one, or first-last.
func formatRange(r flow.AddressRange) string {
	if r.First == r.Last {
		return r.First.String()
	}
	for bits := range r.First.BitLen() + 1 {
		p := netip.PrefixFrom(r.First, bits)
		if p.Masked().Addr() != r.First {
			continue
		}
		if pr, err := flow.PrefixRange(p); err == nil && pr.Last == r.Last {
			return p.String()
		}
	}
	return r.First.String() + "-" + r.Last.String()
}

// formatRanges formats every range.
func formatRanges(rs []flow.AddressRange) []string {
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		out = append(out, formatRange(r))
	}
	return out
}

// parseRange reads what formatRange writes, and any prefix or address.
func parseRange(s string) (flow.AddressRange, error) {
	s = strings.TrimSpace(s)
	if first, last, ok := strings.Cut(s, "-"); ok {
		a, err := netip.ParseAddr(strings.TrimSpace(first))
		if err != nil {
			return flow.AddressRange{}, fmt.Errorf("firewall: range %q: %w", s, err)
		}
		b, err := netip.ParseAddr(strings.TrimSpace(last))
		if err != nil {
			return flow.AddressRange{}, fmt.Errorf("firewall: range %q: %w", s, err)
		}
		r := flow.AddressRange{First: a, Last: b}
		if !r.Valid() {
			return flow.AddressRange{}, fmt.Errorf("firewall: range %q is not increasing", s)
		}
		return r, nil
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return flow.AddressRange{}, fmt.Errorf("firewall: prefix %q: %w", s, err)
		}
		return flow.PrefixRange(p.Masked())
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return flow.AddressRange{}, fmt.Errorf("firewall: address %q: %w", s, err)
	}
	return flow.AddressRange{First: a, Last: a}, nil
}

// parseRanges reads stored ranges; malformed entries are skipped, since
// they were written by formatRange.
func parseRanges(ss []string) []flow.AddressRange {
	out := make([]flow.AddressRange, 0, len(ss))
	for _, s := range ss {
		if r, err := parseRange(s); err == nil {
			out = append(out, r)
		}
	}
	return out
}

func formatInterval(i flow.Interval) string {
	if i.Low == i.High {
		return strconv.Itoa(int(i.Low))
	}
	return strconv.Itoa(int(i.Low)) + "-" + strconv.Itoa(int(i.High))
}

func fullPorts(i flow.Interval) bool { return i.Low == 0 && i.High == 65535 }

func fullByte(i flow.Interval) bool { return i.Low == 0 && i.High == 255 }

// formatService writes one protocol and port tuple, such as tcp/443,
// udp/53 sport 1000, icmp 8/0 or any.
func formatService(protocol, sport, dport, icmpType, icmpCode flow.Interval) string {
	if fullByte(protocol) {
		return "any"
	}
	name := formatInterval(protocol)
	if protocol.Low == protocol.High {
		if n, ok := protocolNames[protocol.Low]; ok {
			name = n
		}
	}
	switch name {
	case "tcp", "udp":
		s := name
		if !fullPorts(dport) {
			s += "/" + formatInterval(dport)
		}
		if !fullPorts(sport) {
			s += " sport " + formatInterval(sport)
		}
		return s
	case "icmp", "icmpv6":
		if !fullByte(icmpType) {
			name += " " + formatInterval(icmpType)
			if !fullByte(icmpCode) {
				name += "/" + formatInterval(icmpCode)
			}
		}
		return name
	}
	return "ip/" + name
}

// formatTerm formats a native service term.
func formatTerm(t fm.ServiceTerm) string {
	return formatService(t.Protocol, t.SourcePort, t.DestinationPort, t.ICMPType, t.ICMPCode)
}

// formatRegion writes one traffic region as "source → destination service".
func formatRegion(r flow.TrafficRegion) string {
	return formatRange(r.Source) + " → " + formatRange(r.Destination) + " " +
		formatService(r.Protocol, r.SourcePort, r.DestinationPort, r.ICMPType, r.ICMPCode)
}

// formatTraffic formats every region; nil when there is none.
func formatTraffic(rs []flow.TrafficRegion) []string {
	if len(rs) == 0 {
		return nil
	}
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		out = append(out, formatRegion(r))
	}
	return out
}

// joinLimited joins at most n items and notes how many were left out.
func joinLimited(items []string, n int) string {
	if len(items) <= n {
		return strings.Join(items, ", ")
	}
	return strings.Join(items[:n], ", ") + fmt.Sprintf(" 等 %d 项", len(items))
}

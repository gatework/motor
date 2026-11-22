package firewall

import (
	"fmt"
	"net/netip"
	"strings"

	"go4.org/netipx"

	"github.com/gatework/firemon/traffic"
)

func formatRange(r netipx.IPRange) string {
	if r.From() == r.To() {
		return r.From().String()
	}
	if p, ok := r.Prefix(); ok {
		return p.String()
	}
	return r.String()
}
func formatRanges(rs []netipx.IPRange) []string {
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		out = append(out, formatRange(r))
	}
	return out
}
func parseRange(s string) (netipx.IPRange, error) {
	s = strings.TrimSpace(s)
	if addr, err := netip.ParseAddr(s); err == nil {
		return netipx.IPRangeFrom(addr, addr), nil
	}
	if prefix, err := netip.ParsePrefix(s); err == nil {
		return netipx.RangeOfPrefix(prefix.Masked()), nil
	}
	return netipx.ParseIPRange(s)
}
func addressSet(ss []string) (traffic.AddressSet, error) {
	var out traffic.AddressSet
	for _, s := range ss {
		r, err := parseRange(s)
		if err != nil {
			return out, fmt.Errorf("firewall: invalid network: %w", err)
		}
		out = out.Union(traffic.AddressRange(r.From(), r.To()))
	}
	return out, nil
}
func formatTraffic(r traffic.Region) []string {
	out := []string{}
	for _, s := range r.Spaces() {
		out = append(out, s.String())
	}
	return out
}

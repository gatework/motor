package firemon

import (
	"fmt"

	"github.com/gatework/firemon/traffic"
	"github.com/gatework/netops/v2/set/ipset"
)

func formatRanges(rs []ipset.Range) []string {
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		out = append(out, r.String())
	}
	return out
}

func addressSet(ss []string) (traffic.AddressSet, error) {
	parts := make([]traffic.AddressSet, 0, len(ss))
	for _, s := range ss {
		r, err := ipset.ParseRange(s)
		if err != nil {
			return traffic.AddressSet{}, fmt.Errorf("firemon: invalid network: %w", err)
		}
		var part traffic.AddressSet
		if p, ok := r.Prefix(); ok {
			part = traffic.NewAddressSet(p)
		} else {
			part = traffic.AddressRange(r.From(), r.To())
		}
		if part.IsEmpty() {
			return traffic.AddressSet{}, traffic.ErrInvalidAddress
		}
		parts = append(parts, part)
	}
	return traffic.UnionAll(parts...), nil
}

func formatTraffic(r traffic.Region) []string {
	out := []string{}
	for _, s := range r.Spaces() {
		out = append(out, s.String())
	}
	return out
}

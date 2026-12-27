package assurance

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/go-netdisco"
	"github.com/gatework/motor/internal/netops/device"
)

// Every required source timestamp must fall in the same review window.
// Discovery, MAC learning and IP resolution are separate Netdisco jobs.
type discoveryWindow struct {
	source     *device.Netdisco
	now, since time.Time
	maxAge     time.Duration
}

func (w discoveryWindow) sample(raw *string) *time.Time {
	t := w.source.ParseTime(raw)
	if t == nil || w.maxAge <= 0 || t.After(w.now) || w.now.Sub(*t) > w.maxAge || !t.After(w.since) {
		return nil
	}
	return t
}

func discover(ctx context.Context, source *device.Netdisco, d device.Device, b Binding, domain Domain, now, since time.Time, maxAge time.Duration) Evidence {
	e := Evidence{Source: "netdisco", Port: b.Port, Result: Unknown, Reason: "unavailable"}
	if b.VRF != "" {
		if domain.VRF != "" && b.VRF != domain.VRF {
			e.Reason = "vrf_mismatch"
			return e
		}
		domain.VRF = b.VRF
	}
	if source == nil || !source.Configured() {
		e.Reason = "disabled"
		return e
	}
	ip, err := netip.ParseAddr(d.IP)
	if err != nil || d.IdentityConflict || b.Generation != d.IdentityGeneration || b.DeviceID != d.ID || domain.VLAN < 0 || domain.VLAN > 4094 {
		e.Reason = "identity_mismatch"
		return e
	}
	ref, err := netdisco.NewPortRef(ip, b.NetdiscoPort)
	if err != nil {
		e.Reason = "invalid_port"
		return e
	}
	obs, err := source.Client().Ports.Observe(ctx, ref)
	if err != nil {
		if errors.Is(err, netdisco.ErrIdentityMismatch) {
			e.Reason = "identity_mismatch"
		}
		return e
	}
	if d.Serial != "" && (obs.Device.Serial == nil || strings.TrimSpace(*obs.Device.Serial) != d.Serial) {
		e.Reason = "identity_mismatch"
		return e
	}
	w := discoveryWindow{source: source, now: now, since: since, maxAge: maxAge}
	return w.evaluate(e, obs, domain, b.Endpoint)
}

// evaluate scopes an identity-checked port observation to the reviewed segment.
func (w discoveryWindow) evaluate(e Evidence, obs netdisco.PortObservation, domain Domain, endpoint string) Evidence {
	e.ObservedAt = w.sample(obs.Device.LastDiscover)
	if e.ObservedAt == nil {
		e.Reason = "discovery_stale"
		return e
	}
	endpoints := w.endpoints(obs, domain)
	for value, row := range endpoints {
		if !row.ambiguous {
			e.Endpoints = append(e.Endpoints, value)
		}
	}
	slices.Sort(e.Endpoints)
	e.Result, e.Reason = portStatus(obs)
	if e.Result != Pass {
		return e
	}
	if domain.VLAN != 0 {
		at := w.membership(obs.VLANs, domain.VLAN)
		if at == nil {
			e.Result, e.Reason = Unknown, "vlan_unconfirmed"
			return e
		}
		e.ObservedAt = earliest(e.ObservedAt, at)
	}
	if endpoint != "" {
		key := endpointKey(endpoint)
		row, ok := endpoints[key]
		if !ok || row.ambiguous {
			e.Result, e.Reason = Unknown, "endpoint_unconfirmed"
			return e
		}
		e.ObservedAt = earliest(e.ObservedAt, row.at)
		e.VRF = row.vrf
	}
	return e
}

func portStatus(obs netdisco.PortObservation) (string, string) {
	if obs.Properties != nil && obs.Properties.ErrorDisableCause != nil {
		switch strings.ToLower(strings.TrimSpace(*obs.Properties.ErrorDisableCause)) {
		case "", "none", "notapplicable":
		default:
			return Degraded, "error_disabled"
		}
	}
	if obs.Port.STP != nil {
		switch strings.ToLower(strings.TrimSpace(*obs.Port.STP)) {
		case "blocking", "broken", "discarding":
			return Degraded, "stp_blocked"
		case "listening", "learning":
			return Unknown, "stp_transition"
		}
	}
	pending := false
	for _, value := range []*string{obs.Port.UpAdmin, obs.Port.Up} {
		if value == nil {
			pending = true
			continue
		}
		switch strings.ToLower(strings.TrimSpace(*value)) {
		case "up":
		case "down", "lowerlayerdown", "dormant", "notpresent":
			return Degraded, "interface_down"
		default:
			pending = true
		}
	}
	if pending {
		return Unknown, "port_status_unknown"
	}
	return Pass, ""
}

func (w discoveryWindow) membership(rows []netdisco.DevicePortVLAN, vlan int) *time.Time {
	for i := range rows {
		if rows[i].VLAN == int64(vlan) {
			if at := w.sample(rows[i].LastDiscover); at != nil {
				return at
			}
		}
	}
	return nil
}

func earliest(a, b *time.Time) *time.Time {
	if a.Before(*b) {
		return a
	}
	return b
}

func endpointKey(raw string) string {
	if ip, err := netip.ParseAddr(raw); err == nil && ip.Zone() == "" && !ip.Unmap().IsUnspecified() && !ip.Unmap().IsMulticast() {
		return ip.Unmap().String()
	}
	if mac, err := net.ParseMAC(raw); err == nil && len(mac) == 6 && mac[0]&1 == 0 && mac.String() != "00:00:00:00:00:00" {
		return mac.String()
	}
	return ""
}

type learnedEndpoint struct {
	mac, vrf  string
	vlan      int
	at        *time.Time
	ambiguous bool
}

// Keep the whole identity while reducing the observations to an API list.
// A shared IP in two routing tables cannot prove an unqualified IP binding.
func (w discoveryWindow) endpoints(obs netdisco.PortObservation, domain Domain) map[string]learnedEndpoint {
	vlan := domain.VLAN
	out := make(map[string]learnedEndpoint)
	learned := w.sample(obs.Device.LastMACSuck)
	if learned == nil {
		return out
	}
	for _, n := range obs.Nodes {
		id, err := strconv.Atoi(n.VLAN)
		mac := endpointKey(n.MAC)
		last := w.sample(n.TimeLast)
		if err != nil || mac == "" || n.Activity() != netdisco.ActivityCurrent || last == nil || vlan != 0 && id != vlan {
			continue
		}
		row := learnedEndpoint{mac: mac, vlan: id, at: earliest(last, learned)}
		addEndpoint(out, mac, row)
		for _, binding := range n.IPs {
			address := endpointKey(binding.IP)
			at := w.sample(binding.TimeLast)
			if address == "" || binding.Activity() != netdisco.ActivityCurrent || at == nil {
				continue
			}
			ip := row
			ip.at = earliest(ip.at, at)
			if binding.VRF == nil {
				ip.ambiguous = true
			} else {
				ip.vrf = *binding.VRF
				if domain.VRF != "" && ip.vrf != domain.VRF {
					continue
				}
			}
			addEndpoint(out, address, ip)
		}
	}
	return out
}

func addEndpoint(rows map[string]learnedEndpoint, key string, row learnedEndpoint) {
	if prev, ok := rows[key]; ok {
		row.ambiguous = row.ambiguous || prev.ambiguous || row.mac != prev.mac || row.vrf != prev.vrf || row.vlan != prev.vlan
		row.at = earliest(prev.at, row.at)
	}
	rows[key] = row
}

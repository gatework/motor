package assurance

import (
	"context"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/go-zabbix"
	"github.com/gatework/motor/internal/netops/device"
)

// Report preserves individual outcomes even if a different source vetoes the change.
type Report struct {
	Result   string     `json:"result"`
	Evidence []Evidence `json:"evidence"`
	Attempts int        `json:"attempts"`
}

func (r *Report) add(e Evidence) {
	r.Evidence = append(r.Evidence, e)
	if r.Result != Degraded && (r.Result != Unknown || e.Result == Degraded) {
		r.Result = e.Result
	}
}

// Domain constrains local learning and routed IP evidence for the same port.
// Zero values are unqualified discovery only.
type Domain struct {
	VLAN int
	VRF  string
}

// Check samples once before intent. After a write only unknown observations
// may be polled. Every successful sample must postdate configuration readback.
func (s *Service) Check(ctx context.Context, d device.Device, scope Scope, domain Domain, since time.Time) Report {
	return s.Review(ctx, d, scope, domain, since, since)
}

// Review looks for severe events from intent onward, even if recovered by
// readback. Samples must be newer than the completed configuration readback.
func (s *Service) Review(ctx context.Context, d device.Device, scope Scope, domain Domain, started, since time.Time) Report {
	if len(scope.Bindings) == 0 {
		return Report{Result: Skipped}
	}
	if !since.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.cfg.Timeout)
		defer cancel()
	}
	var r Report
	for i := 1; ; i++ {
		r = Report{Attempts: i}
		for _, b := range scope.Bindings {
			if b.NetdiscoPort != "" {
				r.add(s.discovery(ctx, d, b, domain, since))
			}
			if b.HostID != "" {
				r.add(s.monitorWindow(ctx, d, b, started, since))
			}
		}
		if r.Result == Pass && !s.Fresh(r, time.Now()) {
			r.Result = Unknown
		}
		if ctx.Err() != nil && r.Result != Degraded {
			r.Result = Unknown
		}
		if r.Result != Unknown || since.IsZero() {
			return r
		}
		select {
		case <-ctx.Done():
			return r
		case <-time.After(s.cfg.Interval):
		}
	}
}

func (s *Service) discovery(ctx context.Context, d device.Device, b Binding, domain Domain, since time.Time) Evidence {
	if s.source == nil || !s.source.Configured() {
		return Evidence{Source: "netdisco", Port: b.Port, Result: Unknown, Reason: "disabled"}
	}
	return discover(ctx, s.source, d, b, domain, time.Now(), since, s.cfg.MaxAge)
}

func (s *Service) monitor(ctx context.Context, d device.Device, b Binding, since time.Time) Evidence {
	return s.monitorWindow(ctx, d, b, since, since)
}

func (s *Service) monitorWindow(ctx context.Context, d device.Device, b Binding, started, since time.Time) Evidence {
	e := Evidence{Source: "zabbix", Port: b.Port, Result: Unknown, Reason: "unavailable"}
	if s.client == nil {
		return e
	}
	if b.State == "automatic" {
		current, err := match(ctx, s.client, d.IP, b.Port, s.cfg.Rules)
		if err != nil || current.State != "automatic" || current.Template != b.Template || current.HostID != b.HostID || !maps.Equal(current.Items, b.Items) {
			e.Reason = "automatic_match_changed"
			return e
		}
	} else if validateHost(ctx, s.client, d.IP, b.HostID) != nil {
		return e
	}
	now := time.Now()
	from := started
	if from.IsZero() {
		from = now.Add(-s.cfg.MaxAge)
	}
	q := zabbix.ObservationQuery{HostID: zabbix.HostID(b.HostID), From: from.Unix(), Till: now.Unix()}
	for _, item := range b.Items {
		q.ItemIDs = append(q.ItemIDs, zabbix.ItemID(item))
	}
	slices.Sort(q.ItemIDs)
	obs, err := s.client.Metrics().Observe(ctx, q)
	if err != nil {
		return e
	}
	if validateBinding(ctx, s.client, b, obs, s.cfg.Rules) != nil {
		e.Reason = "ownership_changed"
		return e
	}
	return evaluate(b, obs, time.Now(), started, since, s.cfg.MaxAge)
}

func evaluate(b Binding, obs zabbix.Observation, now, started, since time.Time, maxAge time.Duration) Evidence {
	e := Evidence{Source: "zabbix", Port: b.Port, Result: Unknown, Reason: "coverage_incomplete", Samples: map[string]string{}}
	if ids := severe(obs, started); len(ids) > 0 {
		e.Result, e.Reason, e.Alerts = Degraded, "severe_alert", ids
		return e
	}
	if obs.Host.Status != "0" || obs.Host.MaintenanceStatus != "0" || len(obs.Items) == 0 || len(obs.Items) != len(b.Items) {
		return e
	}
	e.Result, e.Reason = Pass, ""
	if obs.Partial {
		e.Result, e.Reason = Unknown, "coverage_incomplete"
	}
	for _, t := range obs.Triggers {
		if t.Status == "0" && (t.State != "0" || t.Value == "1" && (t.Priority == "4" || t.Priority == "5")) {
			e.Result, e.Reason = Unknown, "trigger_unknown"
		}
	}
	for _, item := range obs.Items {
		at := sampleTime(item.LastClock, item.LastNS)
		if item.Status != "0" || item.State != "0" || at.After(now) || now.Sub(at) > maxAge || !at.After(since) {
			e.Result, e.Reason = Unknown, "sample_unavailable"
			continue
		}
		if e.ObservedAt == nil || at.Before(*e.ObservedAt) {
			e.ObservedAt = &at
		}
		value, valid := sampleValue(item.LastValue)
		if !valid {
			e.Result, e.Reason = Unknown, "sample_invalid"
			continue
		}
		e.Samples[string(item.ItemID)] = item.LastValue
		if string(item.ItemID) == b.Items["status"] && value != 1 {
			e.Result, e.Reason = Degraded, "interface_down"
			return e
		}
	}
	return e
}

// Fresh rechecks the oldest required sample after any waiting, including
// contention on the device and approval rows at the intent boundary.
func (s *Service) Fresh(r Report, now time.Time) bool {
	if r.Result != Pass {
		return false
	}
	for _, e := range r.Evidence {
		if e.Result != Pass || e.ObservedAt == nil || e.ObservedAt.After(now) || now.Sub(*e.ObservedAt) > s.cfg.MaxAge {
			return false
		}
	}
	return true
}

var decimalSample = regexp.MustCompile(`^[0-9]+(?:[.][0-9]+)?(?:[eE][+-]?[0-9]+)?$`)

func sampleValue(raw string) (float64, bool) {
	if !decimalSample.MatchString(raw) {
		return 0, false
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsInf(v, 0) {
		return 0, false
	}
	if v == 0 {
		mantissa, _, _ := strings.Cut(strings.ToLower(raw), "e")
		if strings.ContainsAny(mantissa, "123456789") {
			return 0, false
		}
	}
	return v, true
}

func sampleTime(clock, ns string) time.Time {
	sec, err := strconv.ParseInt(clock, 10, 64)
	if err != nil || sec <= 0 {
		return time.Time{}
	}
	if ns == "" {
		ns = "0"
	}
	nano, err := strconv.ParseInt(ns, 10, 64)
	if err != nil || nano < 0 || nano >= 1e9 {
		return time.Time{}
	}
	return time.Unix(sec, nano).UTC()
}

// Observe limits the event set to triggers containing the selected items.
// Open problems predate the window. A severe problem raised and recovered
// inside the change window also needs manual review.
func severe(obs zabbix.Observation, since time.Time) []string {
	var ids []string
	for _, p := range obs.Problems {
		if p.Severity == "4" || p.Severity == "5" {
			ids = append(ids, string(p.EventID))
		}
	}
	if !since.IsZero() {
		for _, e := range obs.Events {
			if e.Value == "1" && (e.Severity == "4" || e.Severity == "5") && !sampleTime(e.Clock, e.NS).Before(since) {
				ids = append(ids, string(e.EventID))
			}
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

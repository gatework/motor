package circuit

import (
	"context"
	"time"

	"github.com/gatework/go-zabbix"
)

// periods maps the supported traffic windows to their length. Windows
// longer than a day read trends instead of raw history.
var periods = map[string]time.Duration{
	"1h": time.Hour, "6h": 6 * time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour,
}

// Traffic is a circuit's monitored traffic over one window.
type Traffic struct {
	Period     string   `json:"period"`
	From       int64    `json:"from"`
	Till       int64    `json:"till"`
	Configured bool     `json:"configured"`
	Series     []Series `json:"series"`
}

// Series is one direction at one end.
type Series struct {
	Side       string                `json:"side"`
	Direction  string                `json:"direction"`
	HostID     string                `json:"hostId"`
	ItemID     string                `json:"itemId"`
	Interface  string                `json:"interface"`
	Mode       string                `json:"mode"`
	State      string                `json:"state"`
	Points     []zabbix.TrafficPoint `json:"points"`
	CurrentBPS *float64              `json:"currentBps"`
	PeakBPS    *float64              `json:"peakBps"`
	LastSample *int64                `json:"lastSampleAt"`
	Partial    bool                  `json:"partial"`
	Stale      bool                  `json:"stale"`
}

// Series states.
const (
	StateOK          = "ok"
	StateEmpty       = "empty"
	StateUnavailable = "unavailable"
	StateUnbound     = "unbound"
)

// Traffic reads both directions at both ends. One series failing marks
// that series unavailable rather than failing the whole request.
func (s *Service) Traffic(ctx context.Context, id int64, period string) (Traffic, error) {
	window, ok := periods[period]
	if !ok {
		return Traffic{}, ErrPeriod
	}
	c, err := s.Get(ctx, id)
	if err != nil {
		return Traffic{}, err
	}
	till := s.now().Truncate(time.Second)
	out := Traffic{
		Period: period, From: till.Add(-window).Unix(), Till: till.Unix(),
		Configured: s.metrics != nil, Series: []Series{},
	}
	if s.metrics == nil {
		return out, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	mode := "history"
	if window > 24*time.Hour {
		mode = "trend"
	}
	for _, end := range []struct {
		side string
		e    Endpoint
	}{{"a", c.A}, {"z", c.Z}} {
		for _, dir := range []struct{ name, item string }{{"in", end.e.ZabbixInItem}, {"out", end.e.ZabbixOutItem}} {
			sr := Series{
				Side: end.side, Direction: dir.name, HostID: end.e.ZabbixHostID, ItemID: dir.item,
				Interface: end.e.Interface, Mode: mode, Points: []zabbix.TrafficPoint{},
			}
			if dir.item == "" {
				sr.State = StateUnbound
				out.Series = append(out.Series, sr)
				continue
			}
			ts, err := s.metrics.Traffic(ctx, zabbix.TrafficQuery{
				HostID: sr.HostID, ItemID: sr.ItemID, From: out.From, Till: out.Till, UseTrends: mode == "trend",
			})
			switch {
			case err != nil:
				sr.State = StateUnavailable
			case ts.SampleCount == 0:
				sr.State = StateEmpty
			default:
				sr.State = StateOK
			}
			if err == nil {
				sr.Points, sr.CurrentBPS, sr.PeakBPS = ts.Points, ts.CurrentBPS, ts.PeakBPS
				sr.LastSample, sr.Partial, sr.Stale = ts.LastSampleAt, ts.Partial, ts.Stale
			}
			out.Series = append(out.Series, sr)
		}
	}
	return out, nil
}

// ZabbixHosts searches monitored hosts for binding.
func (s *Service) ZabbixHosts(ctx context.Context, keyword string) (zabbix.MonitoredHostList, error) {
	if s.metrics == nil {
		return zabbix.MonitoredHostList{}, ErrZabbixOff
	}
	res, err := s.metrics.Hosts(ctx, keyword)
	if err != nil {
		return zabbix.MonitoredHostList{}, zabbixError(err)
	}
	return res, nil
}

// ZabbixItems lists a host's rate items for binding.
func (s *Service) ZabbixItems(ctx context.Context, hostID, keyword string) (zabbix.MonitoredItemList, error) {
	if s.metrics == nil {
		return zabbix.MonitoredItemList{}, ErrZabbixOff
	}
	res, err := s.metrics.Items(ctx, hostID, keyword)
	if err != nil {
		return zabbix.MonitoredItemList{}, zabbixError(err)
	}
	return res, nil
}

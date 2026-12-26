package circuit

import (
	"context"
	"time"

	"github.com/gatework/go-zabbix"
)

func trafficWindow(period string) time.Duration {
	switch period {
	case "1h":
		return time.Hour
	case "6h":
		return 6 * time.Hour
	case "24h":
		return 24 * time.Hour
	case "7d":
		return 7 * 24 * time.Hour
	}
	return 0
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
	Side       string         `json:"side"`
	Direction  string         `json:"direction"`
	HostID     HostID         `json:"hostId"`
	ItemID     ItemID         `json:"itemId"`
	Interface  string         `json:"interface"`
	Mode       string         `json:"mode"`
	State      string         `json:"state"`
	Points     []TrafficPoint `json:"points"`
	CurrentBPS *float64       `json:"currentBps"`
	PeakBPS    *float64       `json:"peakBps"`
	LastSample *int64         `json:"lastSampleAt"`
	Partial    bool           `json:"partial"`
	Stale      bool           `json:"stale"`
	Missing    bool           `json:"missing"`
	Truncated  bool           `json:"truncated"`
	Invalid    bool           `json:"invalid"`
}

// TrafficPoint preserves observed zero and uses nil for missing evidence.
type TrafficPoint struct {
	Clock int64    `json:"clock"`
	BPS   *float64 `json:"bps"`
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
	window := trafficWindow(period)
	if window == 0 {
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
	var queries []zabbix.TrafficQuery
	var slots []int
	for _, end := range []struct {
		side string
		e    Endpoint
	}{{"a", c.A}, {"z", c.Z}} {
		for _, dir := range []struct {
			name string
			item ItemID
		}{{"in", end.e.ZabbixInItem}, {"out", end.e.ZabbixOutItem}} {
			sr := Series{Side: end.side, Direction: dir.name, HostID: end.e.ZabbixHostID, ItemID: dir.item,
				Interface: end.e.Interface, Mode: mode, Points: []TrafficPoint{}, State: StateUnbound}
			if dir.item != "" {
				sr.State = StateUnavailable
				slots = append(slots, len(out.Series))
				queries = append(queries, zabbix.TrafficQuery{
					HostID: zabbix.HostID(sr.HostID), ItemID: zabbix.ItemID(sr.ItemID),
					From: out.From, Till: out.Till, UseTrends: mode == "trend",
				})
			}
			out.Series = append(out.Series, sr)
		}
	}
	if len(queries) == 0 {
		return out, nil
	}
	results, err := s.metrics.TrafficBatch(ctx, queries)
	if err != nil {
		return Traffic{}, zabbixError(err)
	}
	if len(results) != len(queries) {
		return Traffic{}, ErrZabbixUnavailable
	}
	for i, result := range results {
		if result.Err == nil {
			out.Series[slots[i]].populate(result.Series)
		}
	}
	return out, nil
}

func (s *Series) populate(series zabbix.TrafficSeries) {
	s.State = StateOK
	if series.SampleCount == 0 {
		s.State = StateEmpty
	}
	s.Points = make([]TrafficPoint, len(series.Points))
	for i, point := range series.Points {
		s.Points[i] = TrafficPoint{Clock: point.Clock, BPS: point.BPS}
	}
	s.CurrentBPS, s.PeakBPS = series.CurrentBPS, series.PeakBPS
	s.LastSample, s.Partial, s.Stale = series.LastSampleAt, series.Partial, series.Stale
	s.Missing, s.Truncated, s.Invalid = series.Missing, series.Truncated, series.Invalid
}

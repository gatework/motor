package wireless

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/gatework/go-netops/evidence"
	gowireless "github.com/gatework/go-wireless"
	"github.com/gatework/go-wireless/parser"
	"github.com/gatework/go-wireless/wlan"
)

// maxIssueCodes bounds the issue codes kept per dimension result.
const maxIssueCodes = 20

// observed is a collected snapshot decoded into typed facts, with the
// outcome of each requested dimension.
type observed struct {
	at          time.Time
	controller  *wlan.Controller
	results     []DimensionResult
	lldpAPs     []string // APs whose LLDP read was complete
	sessionCode string   // first collection-level issue, when the session failed
}

// decode converts a snapshot into typed facts. requested are the
// dimensions asked of the device; unsupported ones the profile cannot read.
func decode(snap gowireless.Snapshot, requested, unsupported []string) (observed, error) {
	dims := map[evidence.Dimension]wlan.Observed{}
	for name, o := range snap.Dimensions() {
		if name == gowireless.Collection {
			continue
		}
		records, err := rawRecords(o.Records())
		if err != nil {
			return observed{}, err
		}
		issues, err := rawRecords(o.Issues())
		if err != nil {
			return observed{}, err
		}
		dims[evidence.Dimension(name)] = wlan.Observed{Status: evidence.Status(o.Status()), Records: records, Issues: issues}
	}
	out := observed{
		at:         snap.ObservedAt().UTC().Truncate(time.Microsecond),
		controller: wlan.NewController(wlan.Identity{}, dims),
	}
	out.lldpAPs = completeLLDP(snap.Dimension(gowireless.LLDP))
	for _, d := range requested {
		out.results = append(out.results, out.result(d))
	}
	for _, d := range unsupported {
		out.results = append(out.results, DimensionResult{Dimension: d, Status: string(evidence.StatusUnsupported), Issues: []string{"unsupported_platform_dimension"}})
	}
	if issues := snap.Dimension(gowireless.Collection).Issues(); len(issues) > 0 {
		out.sessionCode, _ = issues[0]["code"].(string)
	}
	return out, nil
}

// status is the collection outcome: succeeded when every supported
// dimension is complete, partial when some evidence is usable.
func (o observed) status() CollectionStatus {
	complete, usable, total := 0, 0, 0
	for _, r := range o.results {
		switch evidence.Status(r.Status) {
		case evidence.StatusUnsupported, evidence.StatusNotRequested:
			continue
		case evidence.StatusComplete:
			complete++
			usable++
		case evidence.StatusPartial:
			usable++
		case evidence.StatusFailed:
		}
		total++
	}
	switch {
	case total > 0 && complete == total:
		return CollectionSucceeded
	case usable > 0:
		return CollectionPartial
	}
	return CollectionFailed
}

func (o observed) complete(dim string) bool {
	return o.controller.Coverage.Status(evidence.Dimension(dim)).Complete()
}

func (o observed) result(dim string) DimensionResult {
	c := o.controller
	d := evidence.Dimension(dim)
	r := DimensionResult{Dimension: dim, Status: string(c.Coverage.Status(d)), Issues: []string{}}
	if _, ok := c.Coverage[d]; !ok {
		r.Status = string(evidence.StatusFailed)
		r.Issues = append(r.Issues, "not_observed")
	}
	switch dim {
	case DimAccessPoints:
		r.Count = len(c.AccessPoints)
	case DimRadios:
		r.Count = len(c.Radios)
	case DimBSSes:
		r.Count = len(c.BSSes)
	case DimClients:
		r.Count = len(c.Clients)
	case DimLLDP:
		r.Count = len(c.LLDP)
	}
	for _, i := range c.Issues[d] {
		// Selecting APs always filters the AP scope; that is the request,
		// not a defect of the evidence.
		if dim == DimLLDP && i.Code == "ap_scope_filtered" {
			continue
		}
		if !slices.Contains(r.Issues, i.Code) && len(r.Issues) < maxIssueCodes {
			r.Issues = append(r.Issues, i.Code)
		}
	}
	if dim == DimLLDP && r.Status == string(evidence.StatusPartial) && len(r.Issues) == 0 {
		r.Status = string(evidence.StatusComplete)
	}
	return r
}

// completeLLDP returns the APs whose LLDP read was complete.
func completeLLDP(o gowireless.Observation) []string {
	var out []string
	for _, e := range o.Evidence() {
		if e["kind"] != "ap_lldp_result" || e["status"] != string(gowireless.Complete) {
			continue
		}
		if name, ok := e["ap_name"].(string); ok && name != "" {
			out = append(out, name)
		}
	}
	return out
}

func rawRecords(records []gowireless.Record) ([]json.RawMessage, error) {
	out := make([]json.RawMessage, 0, len(records))
	for _, r := range records {
		b, err := gowireless.MarshalJSON(r)
		if err != nil {
			return nil, fmt.Errorf("wireless: encode record: %w", err)
		}
		out = append(out, b)
	}
	return out, nil
}

// accessPoints maps observed APs to rows, one per name.
func (o observed) accessPoints(controllerID int64) []AccessPoint {
	seen := map[string]int{}
	out := make([]AccessPoint, 0, len(o.controller.AccessPoints))
	for _, a := range o.controller.AccessPoints {
		if a.Name == "" {
			continue
		}
		row := AccessPoint{
			ControllerID: controllerID, Name: a.Name, APID: a.APID, Model: a.Model, Serial: a.Serial,
			GroupName: a.GroupName, MAC: a.MACAddress, ManagementIP: deref(a.ManagementIP),
			Status: parser.OnlineStatus(a.OperationalStatus), OSVersion: a.OSVersion,
			ClientCount: number(a.ClientCount), UptimeSeconds: number(cmpOr(a.UptimeSeconds, a.OnlineSeconds)),
			Details: details(a.Details), Present: true, ObservedAt: o.at, Neighbors: []Neighbor{},
			Version: 1, UpdatedAt: o.at,
		}
		if i, ok := seen[a.Name]; ok {
			out[i] = row
			continue
		}
		seen[a.Name] = len(out)
		out = append(out, row)
	}
	return out
}

func (o observed) radios(controllerID int64) []Radio {
	out := make([]Radio, 0, len(o.controller.Radios))
	for _, r := range o.controller.Radios {
		out = append(out, Radio{
			ControllerID: controllerID, APName: r.APName, RadioID: r.RadioID, Band: deref(parser.FrequencyBand(r.Protocol)),
			AdminStatus: r.AdminStatus, Status: r.OperationalStatus, Protocol: r.Protocol, Channel: r.Channel,
			ChannelWidth: number(r.ChannelWidth), NoiseDBm: r.NoiseDBm, Utilization: r.Utilization,
			Details: details(r.Details), ObservedAt: o.at,
		})
	}
	return out
}

func (o observed) bsses(controllerID int64) []BSS {
	out := make([]BSS, 0, len(o.controller.BSSes))
	for _, b := range o.controller.BSSes {
		d := details(b.Details)
		if len(b.Security) > 0 {
			if raw, err := json.Marshal(b.Security); err == nil {
				d["security"] = raw
			}
		}
		out = append(out, BSS{
			ControllerID: controllerID, APName: b.APName, RadioID: b.RadioID, BSSID: b.BSSID, SSID: b.SSID,
			Profile: b.Profile, Status: b.OperationalStatus, ClientCount: number(b.ClientCount),
			VLAN: cmpOr(b.ServiceVLAN, b.VLAN), Details: d, ObservedAt: o.at,
		})
	}
	return out
}

func (o observed) clients(controllerID int64) []Client {
	out := make([]Client, 0, len(o.controller.Clients))
	for _, c := range o.controller.Clients {
		out = append(out, Client{
			ControllerID: controllerID, MAC: c.ClientMAC, IP: deref(c.ClientIP), IPv6: deref(c.ClientIPv6),
			Username: c.Username, APName: c.APName, RadioID: c.RadioID, BSSID: c.BSSID, SSID: c.SSID,
			Band: c.Band, Channel: c.Channel, Protocol: c.Protocol, Security: c.Security, AuthMethod: c.AuthMethod,
			Status: c.OperationalStatus, VLAN: cmpOr(c.ServiceVLAN, c.VLAN), SignalDBm: c.SignalDBm,
			RxRateMbps: c.RxRateMbps, TxRateMbps: c.TxRateMbps,
			OnlineSeconds: number(cmpOr(c.OnlineSeconds, c.UptimeSeconds)), Details: details(c.Details), ObservedAt: o.at,
		})
	}
	return out
}

// neighbors groups the observed LLDP neighbors by AP name.
func (o observed) neighbors() map[string][]Neighbor {
	out := map[string][]Neighbor{}
	for _, n := range o.controller.LLDP {
		out[n.APName] = append(out[n.APName], Neighbor{
			LocalInterface: n.LocalInterface, RemoteChassisID: n.RemoteChassisID, RemoteName: n.RemoteName,
			RemoteInterface: n.RemoteInterface, ManagementAddress: n.ManagementAddress,
		})
	}
	return out
}

func number(n *wlan.Number) *int64 {
	if n == nil {
		return nil
	}
	v, err := n.Int64()
	if err != nil {
		return nil // beyond int64: unknown rather than wrong
	}
	return &v
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// cmpOr returns the first non-nil pointer.
func cmpOr[T any](a, b *T) *T {
	if a != nil {
		return a
	}
	return b
}

func details(d wlan.Details) Details {
	out := make(Details, len(d))
	maps.Copy(out, d)
	return out
}

package wireless

import (
	"cmp"
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/parse"
	sdk "github.com/gatework/wireless"
	"github.com/gatework/wireless/quality"
	"github.com/gatework/wireless/vendors/h3c"
)

// maxIssueCodes bounds the issue codes kept per dimension result.
const maxIssueCodes = 20

// observed is a typed controller snapshot and the results of its requested dimensions.
type observed struct {
	snapshot     *sdk.Snapshot
	at           time.Time
	results      []DimensionResult
	lldp         map[string][]Neighbor // only successfully read APs
	serialDigest string
	sessionCode  string
}

func wirelessDimensions(dims []string) []evidence.Dimension {
	out := make([]evidence.Dimension, 0, len(dims))
	for _, dim := range dims {
		if d := sdkDimension(dim); d != "" && !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	return out
}

func sdkDimension(dim string) evidence.Dimension {
	switch dim {
	case DimAccessPoints, DimRadios, DimLLDP:
		return sdk.DimensionAccessPoints
	case DimBSSes:
		return sdk.DimensionBSS
	case DimClients:
		return sdk.DimensionClients
	default:
		return ""
	}
}

// decodeCapture normalizes a Comware label which the released decoder does
// not recognize. The original capture remains available for coverage checks.
func decodeCapture(ctx context.Context, vendor *h3c.Vendor, raw capture.Capture, dims []string, fallback time.Time) observed {
	normalized := raw
	normalized.Outputs = slices.Clone(raw.Outputs)
	for i, out := range normalized.Outputs {
		if out.Command == h3c.CommandBSS {
			out.Raw = normalizeBSSVLAN(out.Raw)
			normalized.Outputs[i] = out
		}
	}
	return decode(ctx, vendor.Decode(normalized), raw, dims, fallback)
}

func normalizeBSSVLAN(raw string) string {
	const alias = "service vlan id"
	if !strings.Contains(strings.ToLower(raw), alias) {
		return raw
	}
	var normalized strings.Builder
	for line := range strings.SplitAfterSeq(raw, "\n") {
		label, value, ok := strings.Cut(line, ":")
		if ok && parse.NormalizeLabel(label) == alias {
			normalized.WriteString("VLAN ID :")
			normalized.WriteString(value)
		} else {
			normalized.WriteString(line)
		}
	}
	return normalized.String()
}

// decode selects only the requested dimensions. A radio collection reads
// the AP command but is not itself permission to replace AP inventory.
func decode(ctx context.Context, snap *sdk.Snapshot, raw capture.Capture, dims []string, fallback time.Time) observed {
	at := snap.CollectedAt
	if at.IsZero() {
		at = fallback
	}
	o := observed{snapshot: snap, at: at.UTC().Truncate(time.Microsecond)}
	for _, dim := range dims {
		if dim == DimLLDP {
			continue
		}
		status, count, issues := snap.Observed(sdkDimension(dim))
		r := DimensionResult{Dimension: dim, Status: string(status), Count: count, Issues: []string{}}
		for _, issue := range issues {
			r.addIssue(issue.Code)
			if issue.Code == "count_drift" && status.Complete() {
				r.Status = string(evidence.StatusPartial)
			}
		}
		if dim == DimRadios {
			r.Count = 0
			for _, ap := range snap.AccessPoints.Facts {
				r.Count += len(ap.Radios)
			}
		}
		if status == evidence.StatusNotRequested {
			r.Status = string(evidence.StatusFailed)
			r.addIssue("not_observed")
		}
		if r.Status == string(evidence.StatusComplete) {
			r.checkCoverage(ctx, raw, snap)
		}
		o.results = append(o.results, r)
	}
	return o
}

// checkCoverage ensures that a recognized summary and its records agree.
// Require positive evidence of an empty AP, radio or BSS table before
// replacing stored rows. An empty client response is documented by the SDK.
func (r *DimensionResult) checkCoverage(ctx context.Context, raw capture.Capture, snap *sdk.Snapshot) {
	code := ""
	switch r.Dimension {
	case DimAccessPoints:
		code = compareCount(ctx, raw, h3c.CommandAccessPoints, r.Count, "total number of aps")
	case DimRadios:
		code = compareCount(ctx, raw, h3c.CommandAccessPoints, len(snap.AccessPoints.Facts), "total number of aps")
		if r.Count == 0 && len(snap.AccessPoints.Facts) > 0 && code == "" {
			code = "empty_unconfirmed"
		}
	case DimBSSes:
		code = compareCount(ctx, raw, h3c.CommandBSS, r.Count, "current bss number")
	case DimClients:
		code = compareCount(ctx, raw, h3c.CommandClients, r.Count, "total number of clients", "total clients")
		if code == "empty_unconfirmed" {
			output, found := raw.Answer(h3c.CommandClients)
			if lines, err := output.Body(ctx, capture.PromptLike()); found && err == nil && len(lines) == 0 {
				code = ""
			}
		}
	}
	if code != "" {
		r.Status = string(evidence.StatusPartial)
		r.addIssue(code)
	}
}

func compareCount(ctx context.Context, raw capture.Capture, command string, count int, labels ...string) string {
	out, ok := raw.Answer(command)
	if !ok {
		return "not_observed"
	}
	for line := range strings.SplitSeq(out.Raw, "\n") {
		if ctx.Err() != nil {
			return "cancelled"
		}
		label, value, found := strings.Cut(line, ":")
		if !found || !slices.Contains(labels, parse.NormalizeLabel(label)) {
			continue
		}
		if n, err := strconv.Atoi(strings.TrimSpace(value)); err != nil || n != count {
			return "count_mismatch"
		}
		return ""
	}
	if count == 0 {
		return "empty_unconfirmed"
	}
	return ""
}

func (r *DimensionResult) addIssue(code string) {
	if code != "" && !slices.Contains(r.Issues, code) && len(r.Issues) < maxIssueCodes {
		r.Issues = append(r.Issues, code)
	}
}

// status is the collection outcome: succeeded when every supported
// dimension is complete, partial when some evidence is usable.
func (o *observed) status() CollectionStatus {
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
		case evidence.StatusFailed, evidence.StatusUnset:
		}
		total++
	}
	switch {
	case total > 0 && complete == total:
		return CollectionSucceeded
	case usable > 0:
		return CollectionPartial
	default:
		return CollectionFailed
	}
}

func (o *observed) complete(dim string) bool {
	for _, r := range o.results {
		if r.Dimension == dim {
			return evidence.Status(r.Status).Complete()
		}
	}
	return false
}

type readNeighbors func(ctx context.Context, ap sdk.AccessPoint) ([]Neighbor, error)

// collectNeighbors stores complete evidence independently for each selected
// AP. An offline, missing, ambiguous or unverified AP never clears old rows.
func (o *observed) collectNeighbors(ctx context.Context, names []string, read readNeighbors) {
	o.lldp = make(map[string][]Neighbor, len(names))
	r := DimensionResult{Dimension: DimLLDP, Status: string(evidence.StatusFailed), Issues: []string{}}
	if !o.complete(DimAccessPoints) {
		r.addIssue("ap_inventory_incomplete")
		o.results = append(o.results, r)
		return
	}
	byName := make(map[string]sdk.AccessPoint, len(o.snapshot.AccessPoints.Facts))
	addresses := make(map[netip.Addr]int, len(o.snapshot.AccessPoints.Facts))
	ambiguous := map[string]bool{}
	for _, ap := range o.snapshot.AccessPoints.Facts {
		if _, exists := byName[ap.Name]; exists {
			ambiguous[ap.Name] = true
		}
		byName[ap.Name] = ap
		addresses[ap.IP]++
	}
	for _, name := range names {
		ap, ok := byName[name]
		if !ok || !ap.Running() || ambiguous[name] || addresses[ap.IP] != 1 {
			r.addIssue("ap_unavailable")
			continue
		}
		rows, err := read(ctx, ap)
		if err != nil {
			r.addIssue(string(failure.Primary(err)))
			continue
		}
		o.lldp[name] = rows
		r.Count += len(rows)
	}
	switch {
	case len(names) > 0 && len(o.lldp) == len(names):
		r.Status = string(evidence.StatusComplete)
	case len(o.lldp) > 0:
		r.Status = string(evidence.StatusPartial)
	}
	o.results = append(o.results, r)
}

// accessPoints maps observed APs to rows, one per name.
func (o *observed) accessPoints(controllerID int64) []AccessPoint {
	seen := map[string]int{}
	out := make([]AccessPoint, 0, len(o.snapshot.AccessPoints.Facts))
	for _, a := range o.snapshot.AccessPoints.Facts {
		if a.Name == "" {
			continue
		}
		row := AccessPoint{
			ControllerID: controllerID, Name: a.Name, APID: positiveText(a.ID), Model: a.Model, Serial: a.Serial,
			GroupName: a.Group, MAC: macText(a.MAC), ManagementIP: addrText(a.IP),
			Status: onlineStatus(string(a.State)), OSVersion: a.Software,
			ClientCount:   extraInteger(a.Extra, "client count", "number of clients", "online clients"),
			UptimeSeconds: durationSeconds(cmp.Or(a.Uptime, a.Online)),
			Details: textDetails(map[string]string{
				"power_info": a.Power, "description": a.Description, "last_reboot_reason": a.RebootReason,
			}),
			Present: true, ObservedAt: o.at, Neighbors: []Neighbor{}, Version: 1, UpdatedAt: o.at,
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

func (o *observed) radios(controllerID int64) []Radio {
	out := []Radio{}
	for _, ap := range o.snapshot.AccessPoints.Facts {
		for _, r := range ap.Radios {
			out = append(out, toRadio(controllerID, ap.Name, r, o.at))
		}
	}
	return out
}

func toRadio(controllerID int64, name string, r sdk.Radio, at time.Time) Radio {
	status := "Down"
	if r.Up {
		status = "Up"
	}
	var noise *float64
	if v, ok := r.Noise(); ok {
		noise = new(float64(v))
	}
	var usage *int
	if r.Measured() {
		usage = new(r.Usage)
	}
	width := cmp.Or(r.Bandwidth, extraField(r.Extra, "operating bandwidth", "channel band-width"))
	return Radio{
		ControllerID: controllerID, APName: name, RadioID: strconv.Itoa(r.ID), Band: bandText(r.Band()),
		Status: status, Protocol: r.Type, Channel: positive(r.Channel),
		ChannelWidth: widthMHz(width), NoiseDBm: noise, Utilization: usage,
		Details: textDetails(map[string]string{"channel_mode": r.ChannelMode}), ObservedAt: at,
	}
}

func (o *observed) bsses(controllerID int64) []BSS {
	out := make([]BSS, 0, len(o.snapshot.BSS.Facts))
	for _, b := range o.snapshot.BSS.Facts {
		out = append(out, BSS{
			ControllerID: controllerID, APName: b.APName, RadioID: strconv.Itoa(b.RadioID), BSSID: macText(b.BSSID), SSID: b.SSID,
			Profile: b.Template, VLAN: positive(b.VLAN), ObservedAt: o.at,
			Details: textDetails(map[string]string{"akm_mode": b.AKM, "user_authentication_mode": b.UserAuth}),
		})
	}
	return out
}

func (o *observed) clients(controllerID int64) []Client {
	out := make([]Client, 0, len(o.snapshot.Clients.Facts))
	index := sdk.NewIndex(o.snapshot)
	profile := quality.DefaultProfile()
	for v := range index.Clients() {
		row := toClient(controllerID, v.Client, o.at)
		if !o.complete(DimRadios) && !o.complete(DimAccessPoints) {
			v.Radio = nil
		}
		score := profile.Assess(quality.InputOf(&v))
		row.LinkQuality = &LinkQuality{Total: score.Total, Grade: score.Grade.String(), Factors: score.Factors, Cause: score.Cause}
		if v.Radio != nil {
			row.Band = bandText(v.Radio.Band())
			if noise, ok := v.Radio.Noise(); ok && v.Client.RSSI > 0 {
				row.SignalDBm = new(float64(v.Client.RSSI + noise))
			}
		}
		out = append(out, row)
	}
	return out
}

func toClient(controllerID int64, c *sdk.Client, at time.Time) Client {
	fallbackIP, _ := netip.ParseAddr(extraField(c.Extra, "ip address"))
	ip := c.IPv4
	if !ip.IsValid() {
		ip = fallbackIP
	}
	vlan := positive(c.VLAN)
	if v := extraInteger(c.Extra, "service vlan id"); v != nil && *v > 0 && *v <= 4094 {
		vlan = new(int(*v))
	}
	var signal *float64
	if c.RSSI < 0 {
		signal = new(float64(c.RSSI))
	}
	return Client{
		ControllerID: controllerID, MAC: macText(c.MAC), IP: addrText(ip), IPv6: addrText(c.IPv6),
		Username: c.Username, APName: c.APName, RadioID: strconv.Itoa(c.RadioID), BSSID: macText(c.BSSID), SSID: c.SSID,
		Band: bandText(c.Band()), Channel: positive(c.Channel), Protocol: c.Mode, Security: c.Security,
		AuthMethod: cmp.Or(extraField(c.Extra, "authentication method"), c.UserAuth),
		Status:     extraField(c.Extra, "state", "status"), VLAN: vlan, SignalDBm: signal,
		RxRateMbps: positive(c.RxRate), TxRateMbps: positive(c.TxRate), OnlineSeconds: durationSeconds(c.Online),
		Details: textDetails(map[string]string{"akm_mode": c.AKM, "cipher_suite": c.Cipher, "roam_status": c.Roam}), ObservedAt: at,
	}
}

func bandText(band sdk.Band) string {
	switch band {
	case sdk.Band2G4:
		return "2.4GHz"
	case sdk.Band5G:
		return "5GHz"
	case sdk.Band6G:
		return "6GHz"
	case sdk.BandUnset:
		return ""
	default:
		return ""
	}
}

func positive[T ~int | ~float64](n T) *T {
	if n <= 0 {
		return nil
	}
	return &n
}

func positiveText(n int) string {
	if n <= 0 {
		return ""
	}
	return strconv.Itoa(n)
}

func durationSeconds(d time.Duration) *int64 {
	if d <= 0 {
		return nil
	}
	return new(int64(d / time.Second))
}

func macText(mac sdk.MAC) string {
	if mac.IsZero() {
		return ""
	}
	return mac.String()
}

func addrText(addr netip.Addr) string {
	if !addr.IsValid() {
		return ""
	}
	return addr.String()
}

func widthMHz(value string) *int64 {
	number, ok := strings.CutSuffix(strings.ToLower(strings.TrimSpace(value)), "mhz")
	if !ok {
		return nil
	}
	width, err := strconv.ParseInt(strings.TrimSpace(number), 10, 64)
	if err != nil || width <= 0 {
		return nil
	}
	return &width
}

func extraField(fields map[string]string, names ...string) string {
	for _, name := range names {
		for label, value := range fields {
			if parse.NormalizeLabel(label) == name {
				return value
			}
		}
	}
	return ""
}

func extraInteger(fields map[string]string, names ...string) *int64 {
	n, err := strconv.ParseInt(extraField(fields, names...), 10, 64)
	if err != nil || n < 0 {
		return nil
	}
	return &n
}

// Keep explicitly named details rather than exposing arbitrary vendor text.
func textDetails(values map[string]string) Details {
	out := make(Details, len(values))
	for name, value := range values {
		if value != "" {
			out[name], _ = json.Marshal(value) // a string always encodes as JSON
		}
	}
	return out
}

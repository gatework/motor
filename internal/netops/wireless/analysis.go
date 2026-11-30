package wireless

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
)

// Health outcomes. Unknown covers incomplete or stale evidence and facts
// that do not say; no RF thresholds are invented.
const (
	healthAffected      = "affected"
	healthHealthy       = "healthy"
	healthUnknown       = "unknown"
	healthNotApplicable = "notApplicable"
)

// Checks.
const (
	CheckAPAvailability    = "ap_availability"
	CheckRadioAvailability = "radio_availability"
	CheckBSSService        = "bss_service"
	CheckClientAssociation = "client_association"
)

// CheckResult counts the outcomes of one check for one SSID and band.
type CheckResult struct {
	Check         string `json:"check"`
	Dimension     string `json:"dimension"`
	SSID          string `json:"ssid"`
	Band          string `json:"band"`
	Affected      int64  `json:"affected"`
	Healthy       int64  `json:"healthy"`
	Unknown       int64  `json:"unknown"`
	NotApplicable int64  `json:"notApplicable"`
}

// SSIDCount is how many stored clients use an SSID.
type SSIDCount struct {
	SSID    string `json:"ssid"`
	Clients int64  `json:"clients"`
}

// Analysis is a controller's health by check, SSID and band.
type Analysis struct {
	ControllerID int64          `json:"controllerId"`
	Checks       []CheckResult  `json:"checks"`
	SSIDs        []SSIDCount    `json:"ssids"`
	Coverage     []CoverageView `json:"coverage"`
}

// healthRow is one aggregated group of resources before classification.
type healthRow struct {
	SSID, Band string
	A, B       string // check-specific facts
	N          int64
}

// Analyze classifies a controller's stored resources. A dimension whose
// coverage is not complete and fresh yields only unknown outcomes.
func (s *Service) Analyze(ctx context.Context, id int64) (Analysis, error) {
	if _, err := s.controller(ctx, id); err != nil {
		return Analysis{}, err
	}
	cov, err := s.coverage(ctx, id)
	if err != nil {
		return Analysis{}, err
	}
	current := map[string]bool{}
	for _, c := range cov {
		current[c.Dimension] = c.Status == "complete" && !c.Stale
	}
	out := Analysis{ControllerID: id, Checks: []CheckResult{}, SSIDs: []SSIDCount{}, Coverage: cov}
	for _, c := range []struct {
		check, dim, query string
		classify          func(healthRow) string
	}{
		{CheckAPAvailability, DimAccessPoints,
			"SELECT '' AS ssid, '' AS band, status AS a, present::text AS b, count(*) AS n FROM wireless_access_points " +
				"WHERE controller_id = ? GROUP BY status, present", apHealth},
		{CheckRadioAvailability, DimRadios,
			"SELECT '' AS ssid, band, admin_status AS a, status AS b, count(*) AS n FROM wireless_radios " +
				"WHERE controller_id = ? GROUP BY band, admin_status, status", radioHealth},
		{CheckBSSService, DimBSSes,
			"SELECT ssid, '' AS band, '' AS a, '' AS b, count(*) AS n FROM wireless_bsses " +
				"WHERE controller_id = ? GROUP BY ssid", bssHealth},
		{CheckClientAssociation, DimClients,
			"SELECT c.ssid, c.band, CASE WHEN c.ap_name = '' THEN 'none' WHEN EXISTS (SELECT 1 FROM wireless_access_points a " +
				"WHERE a.controller_id = c.controller_id AND a.name = c.ap_name AND a.present) THEN 'known' ELSE 'unknown' END AS a, " +
				"'' AS b, count(*) AS n FROM wireless_clients c WHERE c.controller_id = ? GROUP BY 1, 2, 3", clientHealth},
	} {
		var rows []healthRow
		if err := s.db.WithContext(ctx).Raw(c.query, id).Scan(&rows).Error; err != nil {
			return Analysis{}, fmt.Errorf("wireless: analyze %s %d: %w", c.check, id, err)
		}
		out.Checks = append(out.Checks, tally(c.check, c.dim, rows, current[c.dim], c.classify)...)
	}
	if err := s.db.WithContext(ctx).Model(&Client{}).Where("controller_id = ?", id).
		Select("ssid, count(*) AS clients").Group("ssid").Order("ssid").Scan(&out.SSIDs).Error; err != nil {
		return Analysis{}, fmt.Errorf("wireless: ssid distribution %d: %w", id, err)
	}
	return out, nil
}

// tally groups classified rows by SSID and band.
func tally(check, dim string, rows []healthRow, current bool, classify func(healthRow) string) []CheckResult {
	groups := map[[2]string]*CheckResult{}
	for _, r := range rows {
		key := [2]string{r.SSID, r.Band}
		g := groups[key]
		if g == nil {
			g = &CheckResult{Check: check, Dimension: dim, SSID: r.SSID, Band: r.Band}
			groups[key] = g
		}
		outcome := healthUnknown
		if current {
			outcome = classify(r)
		}
		switch outcome {
		case healthAffected:
			g.Affected += r.N
		case healthHealthy:
			g.Healthy += r.N
		case healthNotApplicable:
			g.NotApplicable += r.N
		default:
			g.Unknown += r.N
		}
	}
	out := make([]CheckResult, 0, len(groups))
	for _, g := range groups {
		out = append(out, *g)
	}
	slices.SortFunc(out, func(a, b CheckResult) int {
		return cmp.Or(cmp.Compare(a.SSID, b.SSID), cmp.Compare(a.Band, b.Band))
	})
	return out
}

// apHealth: an AP the controller reports online is healthy, offline is
// affected; an AP missing from the latest complete list is unknown.
func apHealth(r healthRow) string {
	if r.B != "true" {
		return healthUnknown
	}
	return onlineHealth(r.A)
}

// radioHealth: an administratively disabled radio is not applicable;
// otherwise its operational state decides.
func radioHealth(r healthRow) string {
	switch strings.ToLower(r.A) {
	case "down", "disable", "disabled", "off":
		return healthNotApplicable
	}
	return onlineHealth(r.B)
}

// bssHealth: a BSS with an SSID is serving. That says nothing about RF
// quality.
func bssHealth(r healthRow) string {
	if r.SSID == "" {
		return healthUnknown
	}
	return healthHealthy
}

// clientHealth: a client attached to a present AP is healthy; one that
// names an AP the controller does not list is affected.
func clientHealth(r healthRow) string {
	switch r.A {
	case "known":
		return healthHealthy
	case "unknown":
		return healthAffected
	}
	return healthUnknown
}

func onlineHealth(status string) string {
	switch onlineStatus(status) {
	case "online":
		return healthHealthy
	case "offline":
		return healthAffected
	}
	return healthUnknown
}

// onlineStatus maps current and previously stored vendor states to API states.
func onlineStatus(raw string) string {
	switch strings.ToLower(raw) {
	case "run", "running", "online", "normal", "nor", "up":
		return "online"
	case "idle", "fault", "offline", "down":
		return "offline"
	default:
		return raw
	}
}

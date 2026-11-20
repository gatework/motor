package firewall

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	fm "github.com/gatework/firemon"
	"github.com/gatework/firemon/config"
	"github.com/gatework/firemon/vendors"

	"github.com/gatework/motor/internal/netops/device"
)

// Vendors lists the configuration dialects firemon parses.
var Vendors = []string{"paloalto", "srx", "huawei", "hillstone", "fortinet", "netscreen", "asa"}

// profileVendors maps the net-connector profiles motor can capture from to
// the firemon dialect of their running configuration.
var profileVendors = map[string]string{
	"fortinet":  "fortinet",
	"hillstone": "hillstone",
	"huawei":    "huawei",
	"juniper":   "srx",
	"palo_alto": "paloalto",
}

// vendorHints infers a dialect from inventory vendor, OS and model text, in
// order; the first match wins.
var vendorHints = []struct{ hint, vendor string }{
	{"palo", "paloalto"}, {"pan-os", "paloalto"},
	{"screenos", "netscreen"}, {"netscreen", "netscreen"},
	{"junos", "srx"}, {"juniper", "srx"}, {"srx", "srx"},
	{"fortigate", "fortinet"}, {"fortinet", "fortinet"}, {"fortios", "fortinet"},
	{"hillstone", "hillstone"}, {"stoneos", "hillstone"},
	{"huawei", "huawei"}, {"usg", "huawei"},
	{"asa", "asa"},
}

// inferVendor returns the dialect inventory suggests, or "".
func inferVendor(d device.Device) string {
	text := strings.ToLower(d.Vendor + " " + d.OS + " " + d.Model)
	for _, h := range vendorHints {
		if strings.Contains(text, h.hint) {
			return h.vendor
		}
	}
	return ""
}

// isFirewall reports whether inventory classifies the device as a firewall.
func isFirewall(d device.Device) bool {
	return d.Type == "firewall" || d.Role == "firewall"
}

// deviceKey names an instance inside firemon graphs and manifests.
func deviceKey(instanceID int64) string { return "fw-" + strconv.FormatInt(instanceID, 10) }

// instanceOf reverses deviceKey.
func instanceOf(key string) int64 {
	id, err := strconv.ParseInt(strings.TrimPrefix(key, "fw-"), 10, 64)
	if err != nil || !strings.HasPrefix(key, "fw-") {
		return 0
	}
	return id
}

// parseConfig parses native configuration text for inst. complete asserts
// the capture was fully received; the graph may still be incomplete when
// the parser meets syntax it does not model.
func parseConfig(ctx context.Context, inst Instance, text string, complete bool, capturedAt *time.Time, maxBytes int) (*fm.Firewall, error) {
	if len(text) > maxBytes {
		return nil, ErrConfigTooLarge
	}
	if strings.TrimSpace(text) == "" {
		return nil, ErrConfigEmpty
	}
	meta := fm.Metadata{Device: deviceKey(inst.ID), Vendor: inst.Vendor, Context: inst.Context}
	if capturedAt != nil {
		meta.CapturedAt = capturedAt.UTC()
	}
	p := vendors.Parser{Limits: config.Limits{MaxBytes: maxBytes}}
	fw, err := p.Parse(ctx, config.Source{Text: text, Complete: complete}, meta)
	switch {
	case err == nil:
		return fw, nil
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return nil, fmt.Errorf("firewall: parse: %w", err)
	case errors.Is(err, vendors.ErrUnsupported):
		return nil, ErrVendor
	}
	// Parser errors may quote configuration text; keep only the class.
	return nil, ErrConfigInvalid
}

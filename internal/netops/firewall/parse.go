package firewall

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	fm "github.com/gatework/firemon"
	"github.com/gatework/firemon/vendors/hillstone"
	"github.com/gatework/firemon/vendors/paloalto"
	"github.com/gatework/netops/parse"

	"github.com/gatework/motor/internal/netops/device"
)

// Vendors lists the configuration dialects firemon parses.
var Vendors = []string{"hillstone", "paloalto"}

var profileVendors = map[string]string{"hillstone": "hillstone", "palo_alto": "paloalto"}
var vendorHints = []struct{ hint, vendor string }{{"palo", "paloalto"}, {"pan-os", "paloalto"}, {"hillstone", "hillstone"}, {"stoneos", "hillstone"}}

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

// parseConfig compiles one supported vendor's configuration for offline evaluation.
func parseConfig(ctx context.Context, inst Instance, text string, maxBytes int) (*fm.Firewall, error) {
	if len(text) > maxBytes {
		return nil, ErrConfigTooLarge
	}
	if strings.TrimSpace(text) == "" {
		return nil, ErrConfigEmpty
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("firewall: parse: %w", err)
	}
	limits := parse.Limits{MaxBytes: maxBytes}
	var cfg *fm.Config
	var err error
	switch inst.Vendor {
	case "hillstone":
		cfg, err = hillstone.New(hillstone.Options{Limits: limits}).Parse(text)
	case "paloalto":
		cfg, err = paloalto.New(paloalto.Options{Limits: limits}).Parse(text)
	default:
		return nil, ErrVendor
	}
	if err != nil {
		return nil, ErrConfigInvalid
	}
	if err = ctx.Err(); err != nil {
		return nil, fmt.Errorf("firewall: compile: %w", err)
	}
	fw, err := fm.Compile(cfg)
	if err != nil {
		return nil, ErrConfigInvalid
	}
	return fw, nil
}

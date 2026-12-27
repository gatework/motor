package firemon

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	fm "github.com/gatework/firemon"
	"github.com/gatework/firemon/vendors/paloalto"
	"github.com/gatework/netops/v2/parse"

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
	return d.Type == device.Firemon || d.Role == device.Firemon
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
		return nil, fmt.Errorf("firemon: parse: %w", err)
	}
	v, err := vendorOf(inst.Vendor)
	if err != nil {
		return nil, err
	}
	p, err := platformOf(v, parse.Limits{MaxBytes: maxBytes})
	if err != nil {
		return nil, err
	}
	cfg, err := p.ParseContext(ctx, text)
	multipleSystems := errors.Is(err, paloalto.ErrMultipleVirtualSystems)
	if multipleSystems {
		// Store an incomplete snapshot with the original source. No single
		// policy view represents this backup.
		cfg, err = p.ParseContext(ctx, "")
	}
	if err != nil {
		return nil, ErrConfigInvalid
	}
	if multipleSystems || !identifiesContext(inst, text) {
		cfg.Diagnostics = append(cfg.Diagnostics, fm.Diagnostic{Reason: "configuration does not establish the requested policy context"})
	}
	if err = ctx.Err(); err != nil {
		return nil, fmt.Errorf("firemon: compile: %w", err)
	}
	fw, err := fm.Compile(cfg)
	if err != nil {
		return nil, ErrConfigInvalid
	}
	return fw, nil
}

// identifiesContext accepts a named PAN-OS source only when its set paths
// explicitly name that one virtual system. Unqualified set output and other
// vendor contexts need an adapter that can establish their native identity.
func identifiesContext(inst Instance, text string) bool {
	if inst.Vendor != "paloalto" {
		return inst.Context == ""
	}
	found := false
	for line := range strings.Lines(text) {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "set" {
			continue
		}
		if inst.Context == "" {
			if fields[1] == "vsys" {
				return false
			}
			continue
		}
		switch fields[1] {
		case "shared", "network", "deviceconfig":
			continue
		case "vsys":
		default:
			return false
		}
		if fields[2] != inst.Context && fields[2] != strconv.Quote(inst.Context) {
			return false
		}
		found = true
	}
	return found || inst.Context == ""
}

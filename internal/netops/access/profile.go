package access

import (
	"regexp"
	"slices"
	"strings"

	"github.com/gatework/net-connector/driver"
	"github.com/gatework/net-connector/vendors"
	"github.com/gatework/netops/v2/device"
)

// unsupportedPlatform matches inventory that a connector profile must not
// be guessed for, even when the vendor has other supported platforms.
var unsupportedPlatform = regexp.MustCompile(`(?i)\b(?:ios[\s_-]*xr|asa\d*|firepower|ftd|aci|catos|screenos|fortimanager|fortianalyzer|linux|windows)\b`)

// Profiles infers and looks up net-connector platforms.
type Profiles struct {
	registry *driver.Registry
}

// NewProfiles returns the profile catalogue of net-connector's built-in
// platforms.
func NewProfiles() Profiles {
	return Profiles{registry: vendors.Builtin()}
}

// Names lists every profile an operator may choose.
func (p Profiles) Names() []string {
	names := p.registry.Platforms()
	slices.Sort(names)
	return names
}

// Valid reports whether name is a known profile.
func (p Profiles) Valid(name string) bool {
	_, err := p.registry.Lookup(name)
	return err == nil
}

// Lookup returns the platform driver for name.
func (p Profiles) Lookup(name string) (driver.Driver, error) {
	return p.registry.Lookup(name)
}

// Infer returns the profile for an inventory identity, or "" when the
// evidence is missing, unsupported or ambiguous. It never contacts the
// device. Wireless controllers and APs of H3C use the wireless profile.
func (p Profiles) Infer(vendor, os, model, deviceType string) string {
	if unsupportedPlatform.MatchString(os + " " + model) {
		return ""
	}
	name, ok := p.registry.Classify(device.Identity{Vendor: vendor, OS: os, Model: model})
	if !ok {
		return ""
	}
	if name == "h3c" && strings.HasPrefix(deviceType, "wireless_") {
		name = "h3c_wireless"
	}
	if !p.Valid(name) {
		return ""
	}
	return name
}

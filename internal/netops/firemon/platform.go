package firemon

import (
	fm "github.com/gatework/firemon"
	"github.com/gatework/firemon/platform"
	"github.com/gatework/netops/v2/parse"
)

// vendorOf maps a motor vendor name to firemon's.
func vendorOf(name string) (fm.Vendor, error) {
	v, err := fm.ParseVendor(name)
	if err != nil {
		return fm.VendorUnset, ErrVendor
	}
	return v, nil
}

// platformOf returns firemon's syntax bundle for a vendor.
func platformOf(v fm.Vendor, limits parse.Limits) (platform.Platform, error) {
	p, err := platform.For(v, platform.Options{Limits: limits})
	if err != nil {
		return platform.Platform{}, ErrVendor
	}
	return p, nil
}

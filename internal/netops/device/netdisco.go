package device

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/gatework/go-netdisco"

	"github.com/gatework/motor/internal/platform/apperr"
)

// Errors reported by the Netdisco source.
var (
	ErrNetdiscoAuth        = apperr.New(apperr.KindUnavailable, "device.netdisco_auth", "Netdisco 认证失败，请检查凭据")
	ErrNetdiscoUnavailable = apperr.New(apperr.KindUnavailable, "device.netdisco_unavailable", "Netdisco 暂不可用")
)

// NetdiscoConfig locates and authenticates against Netdisco. Either an API
// key or a username and password is required.
type NetdiscoConfig struct {
	URL      string
	Username string
	Password string
	APIKey   string
	Tenant   string
	TimeZone string
}

// Netdisco discovers devices from a Netdisco server.
type Netdisco struct {
	location *time.Location
	client   *netdisco.Client // nil when not configured
}

// NewNetdisco returns a source. An empty URL yields an unconfigured source
// whose Fetch reports ErrSyncNotConfigured.
func NewNetdisco(cfg NetdiscoConfig) (*Netdisco, error) {
	if cfg.URL == "" {
		return &Netdisco{}, nil
	}
	var location *time.Location
	if cfg.TimeZone != "" {
		var err error
		location, err = time.LoadLocation(cfg.TimeZone)
		if err != nil || cfg.TimeZone == "Local" {
			return nil, errors.New("device: netdisco needs an explicit IANA time zone")
		}
	}
	opts := []netdisco.Option{netdisco.WithTimeout(30 * time.Second), netdisco.WithTenant(cfg.Tenant)}
	switch {
	case cfg.APIKey != "" && cfg.Username == "" && cfg.Password == "":
		opts = append(opts, netdisco.WithAPIKey(cfg.APIKey))
	case cfg.APIKey == "" && cfg.Username != "" && cfg.Password != "":
		opts = append(opts, netdisco.WithCredentials(cfg.Username, cfg.Password))
	default:
		return nil, errors.New("device: netdisco needs an api key or a username and password")
	}
	c, err := netdisco.New(cfg.URL, opts...)
	if err != nil {
		return nil, fmt.Errorf("device: netdisco client: %w", err)
	}
	return &Netdisco{client: c, location: location}, nil
}

// Configured implements Discoverer.
func (n *Netdisco) Configured() bool { return n.client != nil }

// Client returns the tenant-scoped client for inventory diagnostics, or nil
// if this source is disabled.
func (n *Netdisco) Client() *netdisco.Client { return n.client }

// Fetch stages a complete traversal before the caller starts a transaction.
func (n *Netdisco) Fetch(ctx context.Context) ([]Facts, error) {
	if n.client == nil {
		return nil, ErrSyncNotConfigured
	}
	var out []Facts
	fields := []netdisco.DeviceField{
		netdisco.DeviceFieldIP, netdisco.DeviceFieldName, netdisco.DeviceFieldDNS, netdisco.DeviceFieldSerial,
		netdisco.DeviceFieldVendor, netdisco.DeviceFieldModel, netdisco.DeviceFieldOS, netdisco.DeviceFieldOSVersion,
		netdisco.DeviceFieldLocation, netdisco.DeviceFieldContact, netdisco.DeviceFieldDescription,
		netdisco.DeviceFieldMAC, netdisco.DeviceFieldTags, netdisco.DeviceFieldCreation, netdisco.DeviceFieldLastDiscover,
	}
	for d, err := range n.client.Devices.All(ctx, netdisco.DeviceSearchOptions{Fields: fields}) {
		if err != nil {
			return nil, netdiscoError(err)
		}
		addr, perr := netip.ParseAddr(strings.TrimSpace(d.IP))
		if perr != nil || addr.Zone() != "" || addr.Unmap().IsUnspecified() || addr.Unmap().IsMulticast() {
			return nil, netdiscoError(netdisco.ErrIdentityMismatch)
		}
		addr = addr.Unmap()
		out = append(out, Facts{
			IP: addr.String(), Name: str(d.Name), Hostname: str(d.DNS), Serial: str(d.Serial),
			Vendor: str(d.Vendor), Model: str(d.Model), OS: str(d.OS), OSVersion: str(d.OSVersion),
			Location: str(d.Location), Contact: str(d.Contact), Description: str(d.Description),
			MAC: str(d.MAC), Tags: d.Tags,
			FirstSeenAt: n.ParseTime(d.Creation), LastDiscoveredAt: n.ParseTime(d.LastDiscover),
		})
	}
	return out, nil
}

func netdiscoError(err error) error {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return fmt.Errorf("device: netdisco: %w", err)
	}
	if he, ok := errors.AsType[*netdisco.HTTPError](err); ok && (he.StatusCode == http.StatusUnauthorized || he.StatusCode == http.StatusForbidden) {
		return fmt.Errorf("%w: %w", ErrNetdiscoAuth, err)
	}
	return fmt.Errorf("%w: %w", ErrNetdiscoUnavailable, err)
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return strings.TrimSpace(*p)
}

// ParseTime resolves an observation in the configured source zone. Explicit
// offsets win. An unknown zone or invalid wall time cannot prove freshness.
func (n *Netdisco) ParseTime(p *string) *time.Time {
	if p == nil {
		return nil
	}
	value := strings.TrimSpace(*p)
	for _, layout := range []string{time.RFC3339Nano, time.DateTime + "Z07:00", time.DateTime + "-0700", time.DateTime + "-07"} {
		if t, err := time.Parse(layout, value); err == nil {
			return &t
		}
	}
	if n.location == nil {
		return nil
	}
	for _, layout := range []string{time.DateTime, "2006-01-02T15:04:05"} {
		local, err := time.ParseInLocation(layout, value, n.location)
		if err != nil {
			continue
		}
		// A daylight-saving gap or repeated wall time is ambiguous.
		wall, err := time.Parse(layout, value)
		if err != nil {
			return nil
		}
		_, offset := local.Zone()
		if !wall.Equal(local.Add(time.Duration(offset) * time.Second)) {
			return nil
		}
		for _, delta := range []time.Duration{-24 * time.Hour, 24 * time.Hour} {
			_, other := local.Add(delta).Zone()
			if other != offset {
				_, effective := wall.Add(-time.Duration(other) * time.Second).In(n.location).Zone()
				if effective == other {
					return nil
				}
			}
		}
		return &local
	}
	return nil
}

var _ Discoverer = (*Netdisco)(nil)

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
}

// Netdisco discovers devices from a Netdisco server.
type Netdisco struct {
	client *netdisco.Client // nil when not configured
}

// NewNetdisco returns a source. An empty URL yields an unconfigured source
// whose Fetch reports ErrSyncNotConfigured.
func NewNetdisco(cfg NetdiscoConfig) (*Netdisco, error) {
	if cfg.URL == "" {
		return &Netdisco{}, nil
	}
	opts := []netdisco.Option{netdisco.WithTimeout(30 * time.Second)}
	switch {
	case cfg.APIKey != "":
		opts = append(opts, netdisco.WithAPIKey(cfg.APIKey))
	case cfg.Username != "" && cfg.Password != "":
		opts = append(opts, netdisco.WithCredentials(cfg.Username, cfg.Password))
	default:
		return nil, errors.New("device: netdisco needs an api key or a username and password")
	}
	c, err := netdisco.New(cfg.URL, opts...)
	if err != nil {
		return nil, fmt.Errorf("device: netdisco client: %w", err)
	}
	return &Netdisco{client: c}, nil
}

// Configured implements Discoverer.
func (n *Netdisco) Configured() bool { return n.client != nil }

// Fetch implements Discoverer. It reads every device page by page and skips
// rows without a usable IP address.
func (n *Netdisco) Fetch(ctx context.Context) ([]Facts, error) {
	if n.client == nil {
		return nil, ErrSyncNotConfigured
	}
	var out []Facts
	seen := map[string]bool{}
	for d, err := range n.client.Devices.All(ctx, netdisco.DeviceSearchOptions{Q: "%", Fields: []netdisco.DeviceField{netdisco.DeviceFieldAll}}) {
		if err != nil {
			return nil, netdiscoError(err)
		}
		addr, perr := netip.ParseAddr(strings.TrimSpace(d.IP))
		if perr != nil || seen[addr.String()] {
			continue
		}
		seen[addr.String()] = true
		out = append(out, Facts{
			IP: addr.String(), Name: str(d.Name), Hostname: str(d.DNS), Serial: str(d.Serial),
			Vendor: str(d.Vendor), Model: str(d.Model), OS: str(d.OS), OSVersion: str(d.OSVersion),
			Location: str(d.Location), Contact: str(d.Contact), Description: str(d.Description),
			MAC: str(d.MAC), Tags: d.Tags,
			FirstSeenAt: parseTime(d.Creation), LastDiscoveredAt: parseTime(d.LastDiscover),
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

// parseTime reads Netdisco's timestamp text; unknown formats yield nil.
func parseTime(p *string) *time.Time {
	if p == nil {
		return nil
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999-07", "2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, strings.TrimSpace(*p)); err == nil {
			return &t
		}
	}
	return nil
}

var _ Discoverer = (*Netdisco)(nil)

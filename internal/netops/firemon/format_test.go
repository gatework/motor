package firemon

import (
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/gatework/firemon/traffic"
)

func TestFormatRanges(t *testing.T) {
	t.Parallel()
	if got := formatRanges(nil); got == nil || len(got) != 0 {
		t.Fatalf("empty list = %#v, want []", got)
	}
	s, err := traffic.ParseAddressSet("2001:db8::1,192.0.2.1-192.0.2.7,198.51.100.128/25")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.0.2.1-192.0.2.7", "198.51.100.128/25", "2001:db8::1"}
	if diff := cmp.Diff(want, formatRanges(s.Ranges())); diff != "" {
		t.Fatalf("range serialization (-want +got)\n%s", diff)
	}
}

func TestInventoryNetworkBoundaries(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ in, want string }{
		{"::ffff:192.0.2.1/120", "192.0.2.0/24"},
		{"::fffe:0:0/95", "::fffe:0:0/95"},
		{"192.0.2.1-192.0.2.5", "192.0.2.1-192.0.2.5"},
	} {
		s, err := addressSet([]string{tc.in})
		if err != nil || s.String() != tc.want {
			t.Fatalf("parsed %s as %s (%v)", tc.in, s, err)
		}
	}
	for _, bad := range []string{"any", "fe80::1%en0", "192.0.2.1,192.0.2.2", "::fffe:0:1-::ffff:0:1"} {
		if s, err := addressSet([]string{"192.0.2.1", bad}); err == nil || !s.IsEmpty() {
			t.Fatalf("partial result for %q: %s %v", bad, s, err)
		}
	}
}

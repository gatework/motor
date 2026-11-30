package diagnostic

import (
	"errors"
	"testing"
)

func TestBuild(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		req     Request
		want    string
		wantErr bool
	}{
		{"ping v4", Request{Tool: "ping", Target: "10.0.0.1"}, "ping -n -c 5 -W 2 10.0.0.1", false},
		{"forced family", Request{Tool: "traceroute", Target: "example.com", Family: "6"}, "traceroute -6 -n -m 20 -q 1 -w 1 example.com", false},
		{"iperf defaults", Request{Tool: "iperf3", Target: "10.0.0.1", Reverse: true}, "iperf3 -c 10.0.0.1 -p 5201 -t 10 -i 1 --connect-timeout 5000 --forceflush -R", false},
		{"iperf server", Request{Tool: "iperf3", Mode: "server"}, "iperf3 -s -1 -p 5202 --forceflush", false},
		{"option injection", Request{Tool: "ping", Target: "-f"}, "", true},
		{"family mismatch", Request{Tool: "ping", Target: "10.0.0.1", Family: "6"}, "", true},
		{"multicast", Request{Tool: "ping", Target: "224.0.0.1"}, "", true},
		{"server for ping", Request{Tool: "ping", Mode: "server"}, "", true},
		{"numeric name", Request{Tool: "ping", Target: "999.1"}, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, err := build(tt.req, 5202)
			if tt.wantErr {
				if !errors.Is(err, ErrInvalid) {
					t.Fatalf("build() error = %v, want ErrInvalid", err)
				}
				return
			}
			if err != nil || c.String() != tt.want {
				t.Fatalf("build() = %q, %v; want %q", c.String(), err, tt.want)
			}
		})
	}
}

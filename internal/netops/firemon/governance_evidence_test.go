package firemon

import (
	"strings"
	"testing"
)

// One unresolved dimension must neither invent a confirmed match nor erase a disjoint known dimension.
func TestGovernanceUnknownEvidence(t *testing.T) {
	t.Parallel()
	config := strings.ReplaceAll(readConfig(t, "panos.set"), "client ip-netmask 192.0.2.10/32", "client fqdn client.example.invalid")
	settings := defaultRiskSettings()
	for _, tc := range []struct {
		name, port string
		any        bool
		wantPorts  int
	}{
		{"disjoint known service", "443", true, 0},
		{"possible matching service", "22", true, 1},
		{"ignore known any service", "any", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			text := strings.ReplaceAll(config, "tcp port 443", "tcp port "+tc.port)
			if tc.port == "any" {
				text = strings.ReplaceAll(config, "permit-web service https-custom", "permit-web service any")
			}
			fw, err := parseConfig(t.Context(), Instance{ID: 1, Vendor: "paloalto"}, text, DefaultMaxConfigBytes)
			if err != nil {
				t.Fatal(err)
			}
			controls := []RiskControl{settings.Controls[0], settings.Controls[3]}
			controls[0].IncludeAnyService = tc.any
			review, err := scanRisk(t.Context(), fw, RiskSettings{Version: 1, Ports: settings.Ports, Controls: controls})
			if err != nil {
				t.Fatal(err)
			}
			var ports, unresolved int
			for _, f := range review.Findings {
				if f.Raw != nil || len(f.Reasons) == 0 {
					t.Fatalf("unproven scope became evidence: %+v", f)
				}
				switch f.ControlID {
				case controls[0].ID:
					ports++
				case controls[1].ID:
					unresolved++
				}
			}
			if ports != tc.wantPorts || unresolved != 1 {
				t.Fatalf("got %d port findings, %d unresolved: %+v", ports, unresolved, review)
			}
		})
	}
}

func TestGovernanceZoneExclusionScope(t *testing.T) {
	t.Parallel()
	inst := Instance{ProtectedZones: []string{"inside"}, ZoneExclusions: mustJSON(map[string][]string{"inside": {"192.0.2.0/25"}})}
	snap := Snapshot{ZoneNetworks: mustJSON(map[string][]string{"inside": {"192.0.2.0/24"}})}
	s := newScope(inst, snap)
	if s.coversZone("inside") || s.networks.String() != "192.0.2.128/25" {
		t.Fatalf("excluded hosts still cover an entire zone: %+v", s)
	}
}

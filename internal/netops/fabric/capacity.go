package fabric

import (
	"github.com/gatework/fabric/capacity"
	"github.com/gatework/fabric/device"
)

// capacityUsages uses the same typed observations as the inventory views.
func capacityUsages(sw *device.Switch) []capacity.Usage {
	if !sw.Configured() {
		return nil
	}
	report := capacity.Compute("", nil, []*device.Switch{sw}, capacity.Limits{})
	scale := report.Switches[0]
	out := []capacity.Usage{scale.VLANs, scale.PortChannels}
	if sw.Has(device.DimInterfaces) {
		out = append(out, scale.Ports)
	}
	for _, u := range []capacity.Usage{scale.MACs, scale.NVEPeers} {
		if u.Used >= 0 {
			out = append(out, u)
		}
	}
	return out
}

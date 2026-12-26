package fabric

import (
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/observation"
)

func capacityUsages(sw *device.Switch) []observation.Usage {
	return observation.Capacity(sw)
}

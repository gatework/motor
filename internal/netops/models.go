package netops

import (
	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/circuit"
	"github.com/gatework/motor/internal/netops/deploy"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/netops/diagnostic"
	"github.com/gatework/motor/internal/netops/fabric"
	"github.com/gatework/motor/internal/netops/firewall"
	"github.com/gatework/motor/internal/netops/wireless"
)

// Models returns the network models checked against the migrated schema.
func Models() []any {
	models := []any{
		&device.Device{}, &device.Group{}, &device.SyncState{},
		&circuit.Circuit{},
		&access.ConnectionSetting{}, &access.Lease{}, &access.QuarantineRelease{}, &access.FabricLock{},
		&diagnostic.Run{},
		&deploy.Deployment{}, &deploy.Target{}, &deploy.Receipt{}, &deploy.Event{},
		&wireless.Collection{}, &wireless.Coverage{}, &wireless.AccessPoint{},
		&wireless.Radio{}, &wireless.BSS{}, &wireless.Client{},
		&fabric.Fabric{}, &fabric.RuleSet{}, &fabric.Rule{}, &fabric.Member{}, &fabric.Observation{},
		&fabric.Collection{}, &fabric.CollectionTarget{}, &fabric.Assessment{}, &fabric.Finding{},
		&fabric.Change{}, &fabric.ChangeTarget{}, &fabric.Receipt{},
	}
	return append(models, firewall.Models()...)
}

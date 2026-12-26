package access

import (
	"errors"
	"fmt"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/motor/internal/netops/device"
)

// Identity is the credential-free transport and hardware snapshot approved for a target.
type Identity struct {
	ID                int64  `json:"id"`
	Generation        int64  `json:"generation"`
	ConnectionVersion int64  `json:"connectionVersion"`
	IP                string `json:"ip"`
	Name              string `json:"name"`
	Serial            string `json:"serial"`
	Role              string `json:"role"`
	Vendor            string `json:"vendor"`
	OS                string `json:"os"`
	Model             string `json:"model"`
	Type              string `json:"type"`
	Protocol          string `json:"protocol"`
	Profile           string `json:"profile"`
	Port              int    `json:"port"`
}

// Identity excludes ordinary inventory metadata and sync version bumps.
func (t Target) Identity() Identity {
	d := t.Device
	protocol := t.Config.Protocol
	if protocol == "" {
		protocol = "ssh"
	}
	return Identity{ID: d.ID, Generation: d.IdentityGeneration, ConnectionVersion: t.ConnectionVersion,
		IP: d.IP, Name: d.Name, Serial: d.Serial, Role: d.Role, Vendor: d.Vendor, OS: d.OS, Model: d.Model, Type: d.Type,
		Protocol: protocol, Profile: t.Profile, Port: t.Config.Port}
}

// Lock revalidates the reviewed identity inside the short transaction recording intent.
// Locking the parent row also serializes insertion of the first connection override.
func (i Identity) Lock(tx *gorm.DB, write bool) error {
	if i.ID <= 0 || i.Generation <= 0 || i.Profile == "" {
		return ErrConnectionStale
	}
	lock := clause.Locking{Strength: "UPDATE"}
	var d device.Device
	if err := tx.Clauses(lock).Take(&d, i.ID).Error; err != nil {
		return fmt.Errorf("access: lock identity: %w", err)
	}
	if d.IdentityConflict || (d.Status != device.StatusActive && (write || d.Status != device.StatusPending)) {
		return ErrNotReady
	}
	var setting ConnectionSetting
	err := tx.Clauses(lock).Where("device_id = ?", i.ID).Take(&setting).Error
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return fmt.Errorf("access: lock transport: %w", err)
	}
	current := Target{Device: d, ConnectionVersion: setting.Version, Profile: i.Profile,
		Config: ConnectionConfig{Protocol: setting.Protocol, Port: setting.Port}}
	if setting.Profile != "" {
		current.Profile = setting.Profile
	}
	if current.Identity() != i {
		return ErrConnectionStale
	}
	return nil
}

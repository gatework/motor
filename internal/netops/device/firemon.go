package device

import (
	"context"
	"fmt"
	"net/netip"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/motor/internal/platform/apperr"
)

// ErrManagementAddress reports a missing or invalid device management IP.
var ErrManagementAddress = apperr.New(apperr.KindInvalid, "device.management_address", "请输入有效的设备管理 IP")

// Firemon is the inventory type and role for firewalls.
const Firemon = "firemon"

// RegisterFiremonDevice ensures a firewall exists at the given management address.
// Discovered inventory at the same address keeps its current identity.
func RegisterFiremonDevice(ctx context.Context, db *gorm.DB, actor int64, managementIP, name, vendor string) (Device, error) {
	ip, err := netip.ParseAddr(managementIP)
	if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
		return Device{}, ErrManagementAddress
	}
	row := Device{
		IP: ip.Unmap().String(), Name: name, Vendor: vendor,
		Role: Firemon, Type: Firemon, Status: StatusActive,
		GroupSource: SourceAuto, ClassificationSource: SourceManual,
		CreatedBy: &actor, UpdatedBy: &actor,
	}
	db = db.WithContext(ctx)
	res := db.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "ip"}}, DoNothing: true}).Create(&row)
	if res.Error != nil {
		return Device{}, fmt.Errorf("device: register firemon device: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		if err := db.Take(&row, "ip = ?::inet", ip.Unmap().String()).Error; err != nil {
			return Device{}, fmt.Errorf("device: resolve registered firemon device: %w", err)
		}
	}
	return row, nil
}

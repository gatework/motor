package fabric

import (
	"context"
	"errors"
	"fmt"

	"gorm.io/gorm"

	fabricdevice "github.com/gatework/fabric/device"

	"github.com/gatework/motor/internal/netops/device"
)

// model is a fabric's members with their stored evidence.
type model struct {
	generations map[int64]int64
	fabric      Fabric
	devices     []device.Device
	obs         map[int64]map[string]Observation
}

// typed returns the switches with observations and their inventory IDs.
func (m model) typed(s *Service) ([]*fabricdevice.Switch, map[string]int64) {
	now := s.now()
	var out []*fabricdevice.Switch
	byHost := map[string]int64{}
	nameCount := map[string]int{}
	for _, d := range m.devices {
		nameCount[d.Name]++
		byHost[hostOf(d)] = d.ID
	}
	for _, d := range m.devices {
		if d.Name != "" && nameCount[d.Name] == 1 {
			if _, used := byHost[d.Name]; !used {
				byHost[d.Name] = d.ID
			}
		}
		if td := typedDevice(d, m.obs[d.ID], m.fabric, now); td != nil {
			out = append(out, td)
		}
	}
	return out, byHost
}

// loadModel loads a fabric, its members and their evidence.
func (s *Service) loadModel(ctx context.Context, fabricID int64, dims ...string) (model, error) {
	f, err := s.load(ctx, fabricID)
	if err != nil {
		return model{}, err
	}
	members, gens, err := s.membersWithGenerations(ctx, fabricID)
	if err != nil {
		return model{}, err
	}
	m := model{fabric: f, devices: members, generations: gens}
	m.obs, err = s.observations(ctx, m, dims...)
	return m, err
}

// memberGeneration identifies this assignment, including across moves back
// to the same fabric. The caller may supply a transaction for a write gate.
func memberGeneration(db *gorm.DB, fabricID, deviceID int64) (int64, error) {
	var m Member
	err := db.Select("generation").Where("fabric_id = ? AND device_id = ?", fabricID, deviceID).Take(&m).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return 0, ErrMemberConflict
	}
	if err != nil {
		return 0, fmt.Errorf("fabric: member generation %d: %w", deviceID, err)
	}
	return m.Generation, nil
}

// membersWithGenerations captures the assignment at the same time as its ID.
func (s *Service) membersWithGenerations(ctx context.Context, fabricID int64) ([]device.Device, map[int64]int64, error) {
	var rows []Member
	if err := s.db.WithContext(ctx).Select("device_id, generation").Where("fabric_id = ?", fabricID).Find(&rows).Error; err != nil {
		return nil, nil, fmt.Errorf("fabric: members %d: %w", fabricID, err)
	}
	ids := make([]int64, 0, len(rows))
	generations := make(map[int64]int64, len(rows))
	for _, m := range rows {
		ids = append(ids, m.DeviceID)
		generations[m.DeviceID] = m.Generation
	}
	byID, err := s.inventory.Lookup(ctx, ids)
	if err != nil {
		return nil, nil, fmt.Errorf("fabric: %w", err)
	}
	out := make([]device.Device, 0, len(rows))
	for _, id := range ids {
		d, ok := byID[id]
		if !ok {
			return nil, nil, ErrMemberConflict
		}
		out = append(out, d)
	}
	sortDevices(out)
	return out, generations, nil
}

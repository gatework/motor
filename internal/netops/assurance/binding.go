package assurance

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/page"
)

// BindingInput explicitly declares which observations a port requires.
// Clearing the host or Netdisco port never disables a monitored circuit.
type BindingInput struct {
	DeviceID     int64             `json:"deviceId" binding:"required,gt=0"`
	Generation   int64             `json:"generation" binding:"required,gt=0"`
	Port         string            `json:"port" binding:"required,max=160"`
	Version      int64             `json:"version" binding:"min=0"`
	HostID       string            `json:"hostId" binding:"omitempty,numeric,max=32"`
	Items        map[string]string `json:"items" binding:"max=3"`
	NetdiscoPort string            `json:"netdiscoPort" binding:"max=160"`
	Endpoint     string            `json:"endpoint" binding:"max=64"`
	VRF          string            `json:"vrf" binding:"max=128"`
}

// Filter selects the bindings to display.
type Filter struct {
	page.Query
	DeviceID int64 `form:"deviceId" binding:"min=0"`
}

// Bindings returns a page including unresolved matches.
func (s *Service) Bindings(ctx context.Context, f Filter) (page.Result[Binding], error) {
	q := f.Normalize()
	db := s.db.WithContext(ctx).Model(&Binding{})
	if f.DeviceID > 0 {
		db = db.Where("device_id = ?", f.DeviceID)
	}
	var n int64
	var rows []Binding
	if err := db.Count(&n).Error; err != nil {
		return page.Result[Binding]{}, fmt.Errorf("assurance: count bindings: %w", err)
	}
	if err := db.Order("device_id, port").Offset(q.Offset()).Limit(q.PageSize).Find(&rows).Error; err != nil {
		return page.Result[Binding]{}, fmt.Errorf("assurance: bindings: %w", err)
	}
	return page.New(rows, n, q), nil
}

// Bind verifies both ownership and interface before accepting a manual selection.
func (s *Service) Bind(ctx context.Context, actor, id int64, in BindingInput) (Binding, error) {
	b := Binding{ID: id, DeviceID: in.DeviceID, Generation: in.Generation, Port: canonical(in.Port), Version: in.Version, HostID: in.HostID,
		Items: in.Items, NetdiscoPort: strings.TrimSpace(in.NetdiscoPort), Endpoint: strings.TrimSpace(in.Endpoint), VRF: strings.TrimSpace(in.VRF), State: "manual"}
	if b.VRF != "" {
		if _, err := netip.ParseAddr(endpointKey(b.Endpoint)); err != nil {
			return Binding{}, apperr.ErrInvalid
		}
	}
	if !b.ready() || b.Port == "" || (b.NetdiscoPort != "" && canonical(b.NetdiscoPort) != b.Port) || (id == 0) != (in.Version == 0) {
		return Binding{}, apperr.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	d, err := s.inventory(ctx, b.DeviceID)
	if err != nil {
		return Binding{}, err
	}
	if b.Generation != d.IdentityGeneration {
		return Binding{}, apperr.ErrConflict
	}
	if b.HostID != "" && s.monitor(ctx, d, b, time.Time{}).Result == Unknown {
		return Binding{}, apperr.ErrInvalid.WithMessage("监控归属或采样无法验证")
	}
	if b.NetdiscoPort != "" && s.discovery(ctx, d, b, Domain{}, time.Time{}).Result != Pass {
		return Binding{}, apperr.ErrInvalid.WithMessage("端口或端点无法验证")
	}
	return s.persist(ctx, actor, b, Location{})
}

func (s *Service) inventory(ctx context.Context, id int64) (device.Device, error) {
	var d device.Device
	err := s.db.WithContext(ctx).Take(&d, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return d, apperr.ErrNotFound
	}
	if err != nil {
		return d, fmt.Errorf("assurance: device: %w", err)
	}
	if d.IdentityConflict || d.Status == device.StatusRetired {
		return d, apperr.ErrConflict
	}
	return d, nil
}

func findBinding(db *gorm.DB, id int64, port string) (Binding, error) {
	var all []Binding
	if err := db.Where("device_id = ?", id).Find(&all).Error; err != nil {
		return Binding{}, fmt.Errorf("assurance: lookup binding: %w", err)
	}
	var found Binding
	for _, b := range all {
		if canonical(b.Port) != canonical(port) {
			continue
		}
		if found.ID != 0 {
			return Binding{}, apperr.ErrConflict
		}
		found = b
	}
	return found, nil
}

func (s *Service) persist(ctx context.Context, actor int64, b Binding, loc Location) (Binding, error) {
	b.UpdatedBy, b.UpdatedAt = &actor, time.Now().UTC()
	if b.Items == nil {
		b.Items = map[string]string{}
	}
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var d device.Device
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&d, b.DeviceID).Error; err != nil {
			return fmt.Errorf("assurance: lock binding: %w", err)
		}
		if d.IdentityConflict || d.IdentityGeneration != b.Generation {
			return apperr.ErrConflict
		}
		if loc.FabricID != 0 {
			var member struct{ Generation int64 }
			if err := tx.Table("fabric_members").Clauses(clause.Locking{Strength: "SHARE"}).Select("generation").
				Where("device_id = ? AND fabric_id = ? AND generation = ?", d.ID, loc.FabricID, loc.MemberGeneration).Take(&member).Error; err != nil {
				return apperr.ErrConflict
			}
		}
		old, err := findBinding(tx, b.DeviceID, b.Port)
		if err != nil {
			return err
		}
		if old.ID != b.ID || old.Version != b.Version || (old.State == "manual" && b.State != "manual") {
			return apperr.ErrConflict
		}
		if err := validateCircuits(tx, b); err != nil {
			return err
		}
		b.Version++
		if b.ID == 0 {
			return database.Affected(tx.Create(&b), apperr.ErrConflict)
		}
		res := tx.Model(&Binding{}).Where("id = ? AND version = ?", b.ID, old.Version).
			Select("generation", "port", "netdisco_port", "endpoint", "vrf", "host_id", "items", "template", "state", "version", "updated_by", "updated_at").Updates(&b)
		return database.Affected(res, apperr.ErrConflict)
	})
	return b, err
}

func (s *Service) resolveBinding(ctx context.Context, actor int64, d device.Device, l Location, edit bool) (Binding, error) {
	old, err := findBinding(s.db.WithContext(ctx), d.ID, l.Port)
	if err != nil {
		return Binding{}, err
	}
	if old.ID != 0 && old.Generation != d.IdentityGeneration {
		return old, errBinding
	}
	if old.State == "manual" || s.client == nil || l.Coverage != "complete" || l.Conflict || l.Path == "peer" || l.Path == "remote" {
		return old, nil
	}
	b, err := match(ctx, s.client, d.IP, l.Port, s.cfg.Rules)
	if err != nil {
		return old, err
	}
	if b.State == "" {
		return old, nil
	}
	if b.State == old.State && b.Template == old.Template && b.HostID == old.HostID && maps.Equal(b.Items, old.Items) {
		return old, nil
	}
	b.ID, b.Version, b.DeviceID, b.Generation, b.Port = old.ID, old.Version, d.ID, d.IdentityGeneration, canonical(l.Port)
	// An established match that changes ownership needs a human decision.
	if old.State == "automatic" || old.State == "ambiguous" {
		b.State = "ambiguous"
	}
	if !edit {
		return b, nil
	}
	return s.persist(ctx, actor, b, l)
}

func validateCircuits(tx *gorm.DB, b Binding) error {
	if !b.ready() {
		return nil
	}
	ends, err := circuitEnds(tx, b.DeviceID)
	if err != nil {
		return err
	}
	for _, e := range ends {
		if canonical(e.Interface) == b.Port && (e.ZabbixInItem != "" || e.ZabbixOutItem != "") && !covers(b, e) {
			return apperr.ErrConflict
		}
	}
	return nil
}

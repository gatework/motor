package access

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/net-connector/transport/ssh"

	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/apperr"
)

// Errors returned by connection resolution.
var (
	ErrNotReady        = apperr.New(apperr.KindConflict, "access.not_ready", "设备尚不具备连接条件")
	ErrUnknownProfile  = apperr.New(apperr.KindInvalid, "access.unknown_profile", "未知的连接画像")
	ErrConnectionStale = apperr.New(apperr.KindConflict, "access.connection_conflict", "连接设置已被修改，请刷新后重试")
)

// Mode is what a session will do on the device.
type Mode int

// Modes. A read may open to a pending or active device; a write only to an
// active one.
const (
	ModeRead Mode = iota
	ModeWrite
)

// Readiness reasons, in the order they are checked.
const (
	ReasonDeviceUnavailable  = "device_unavailable"
	ReasonDevicePending      = "device_pending"
	ReasonProfileUnknown     = "profile_unknown"
	ReasonAddressInvalid     = "address_invalid"
	ReasonCredentialsMissing = "credentials_missing"
)

// Credentials sign in to devices.
type Credentials struct {
	Username       string
	Password       string
	EnablePassword string
}

// Config is the server-owned device access configuration.
type Config struct {
	Default        Credentials
	Profiles       map[string]Credentials // per-profile overrides, field by field
	HostKeyPolicy  ssh.Policy
	KnownHosts     string
	LoginTimeout   time.Duration
	CommandTimeout time.Duration
}

// ConnectionSetting is an operator's override of how to reach a device.
type ConnectionSetting struct {
	DeviceID  int64 `gorm:"primaryKey"`
	Profile   string
	Protocol  string
	Port      int
	Version   int64
	UpdatedBy *int64
	UpdatedAt time.Time
}

// TableName implements gorm's tabler.
func (ConnectionSetting) TableName() string { return "device_connections" }

// Connection is the effective way to reach a device and whether it is ready.
type Connection struct {
	DeviceID        int64  `json:"deviceId"`
	Profile         string `json:"profile"`
	ProfileSource   string `json:"profileSource"` // manual, inferred or ""
	InferredProfile string `json:"inferredProfile"`
	Protocol        string `json:"protocol"`
	Port            int    `json:"port"`
	Version         int64  `json:"version"`
	ReadReady       bool   `json:"readReady"`
	WriteReady      bool   `json:"writeReady"`
	Reason          string `json:"reason"`
	WriteReason     string `json:"writeReason"`
}

// ConnectionInput changes a device's connection override. An empty profile
// returns to inference.
type ConnectionInput struct {
	Version  int64  `json:"version"`
	Profile  string `json:"profile" binding:"max=32"`
	Protocol string `json:"protocol" binding:"required,oneof=ssh telnet"`
	Port     int    `json:"port" binding:"min=0,max=65535"`
}

// Target is a resolved, ready device: everything needed to open a session.
// It holds credentials and must never be logged or stored.
type Target struct {
	ConnectionVersion int64
	Device            device.Device
	Profile           string

	Config ConnectionConfig
}

// DeviceReader loads inventory devices.
type DeviceReader interface {
	Get(ctx context.Context, id int64) (device.Device, error)
}

// Connections resolves how to reach devices.
type Connections struct {
	db       *gorm.DB
	devices  DeviceReader
	profiles Profiles
	cfg      Config
}

// NewConnections returns the connection service.
func NewConnections(db *gorm.DB, devices DeviceReader, cfg Config) *Connections {
	if cfg.HostKeyPolicy == "" {
		cfg.HostKeyPolicy = ssh.Strict
	}
	return &Connections{db: db, devices: devices, profiles: NewProfiles(), cfg: cfg}
}

// Profiles lists every profile an operator may choose.
func (s *Connections) Profiles() []string { return s.profiles.Names() }

// Effective returns the connection a device would use now.
func (s *Connections) Effective(ctx context.Context, deviceID int64) (Connection, error) {
	_, c, err := s.loadEffective(ctx, deviceID)
	return c, err
}

// ForDevices evaluates readiness for an inventory page with one settings query.
func (s *Connections) ForDevices(ctx context.Context, devices []device.Device) (map[int64]Connection, error) {
	out := make(map[int64]Connection, len(devices))
	if len(devices) == 0 {
		return out, nil
	}
	ids := make([]int64, len(devices))
	for i, d := range devices {
		ids[i] = d.ID
	}
	var settings []ConnectionSetting
	if err := s.db.WithContext(ctx).Where("device_id IN ?", ids).Find(&settings).Error; err != nil {
		return nil, fmt.Errorf("access: load device connections: %w", err)
	}
	byDevice := make(map[int64]*ConnectionSetting, len(settings))
	for i := range settings {
		byDevice[settings[i].DeviceID] = &settings[i]
	}
	for _, d := range devices {
		out[d.ID] = s.effective(d, byDevice[d.ID])
	}
	return out, nil
}

// Set stores a device's connection override, checking its version (0 when
// no override exists yet).
func (s *Connections) Set(ctx context.Context, actor, deviceID int64, in ConnectionInput) (Connection, error) {
	if in.Profile != "" && !s.profiles.Valid(in.Profile) {
		return Connection{}, ErrUnknownProfile
	}
	if _, err := s.devices.Get(ctx, deviceID); err != nil {
		return Connection{}, fmt.Errorf("access: %w", err)
	}
	now := time.Now()
	db := s.db.WithContext(ctx)
	var res *gorm.DB
	if in.Version == 0 {
		res = db.Clauses(clause.OnConflict{DoNothing: true}).Create(&ConnectionSetting{
			DeviceID: deviceID, Profile: in.Profile, Protocol: in.Protocol, Port: in.Port,
			Version: 1, UpdatedBy: &actor, UpdatedAt: now,
		})
	} else {
		res = db.Model(&ConnectionSetting{}).Where("device_id = ? AND version = ?", deviceID, in.Version).Updates(map[string]any{
			"profile": in.Profile, "protocol": in.Protocol, "port": in.Port,
			"version": gorm.Expr("version + 1"), "updated_by": actor, "updated_at": now,
		})
	}
	if res.Error != nil {
		return Connection{}, fmt.Errorf("access: save connection %d: %w", deviceID, res.Error)
	}
	if res.RowsAffected == 0 {
		return Connection{}, ErrConnectionStale
	}
	return s.Effective(ctx, deviceID)
}

// Resolve returns a ready target for a session in mode, or ErrNotReady
// with the reason.
func (s *Connections) Resolve(ctx context.Context, deviceID int64, mode Mode) (Target, error) {
	d, c, err := s.loadEffective(ctx, deviceID)
	if err != nil {
		return Target{}, err
	}
	ready, reason := c.ReadReady, c.Reason
	if mode == ModeWrite {
		ready, reason = c.WriteReady, c.WriteReason
	}
	if !ready {
		return Target{}, ErrNotReady.WithMessage("设备尚不具备连接条件: " + reason)
	}
	cred := s.credentials(c.Profile)
	return Target{
		Device: d, Profile: c.Profile, ConnectionVersion: c.Version,
		Config: ConnectionConfig{
			Port: c.Port, Protocol: c.Protocol,
			Credentials:   cred,
			HostKeyPolicy: s.cfg.HostKeyPolicy, KnownHosts: s.cfg.KnownHosts,
			LoginTimeout: s.cfg.LoginTimeout, CommandTimeout: s.cfg.CommandTimeout,
		},
	}, nil
}

func (s *Connections) loadEffective(ctx context.Context, deviceID int64) (device.Device, Connection, error) {
	d, err := s.devices.Get(ctx, deviceID)
	if err != nil {
		return device.Device{}, Connection{}, fmt.Errorf("access: %w", err)
	}
	setting, err := s.setting(ctx, deviceID)
	if err != nil {
		return device.Device{}, Connection{}, err
	}
	return d, s.effective(d, setting), nil
}

func (s *Connections) setting(ctx context.Context, deviceID int64) (*ConnectionSetting, error) {
	var cs ConnectionSetting
	err := s.db.WithContext(ctx).Take(&cs, "device_id = ?", deviceID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil //nolint:nilnil // no override is a normal state that callers handle
	}
	if err != nil {
		return nil, fmt.Errorf("access: load connection %d: %w", deviceID, err)
	}
	return &cs, nil
}

func (s *Connections) effective(d device.Device, setting *ConnectionSetting) Connection {
	c := Connection{
		DeviceID:        d.ID,
		InferredProfile: s.profiles.Infer(d.Vendor, d.OS, d.Model, d.Type),
		Protocol:        "ssh",
	}
	if setting != nil {
		c.Protocol, c.Port, c.Version = setting.Protocol, setting.Port, setting.Version
		if setting.Profile != "" {
			c.Profile, c.ProfileSource = setting.Profile, "manual"
		}
	}
	if c.Profile == "" && c.InferredProfile != "" {
		c.Profile, c.ProfileSource = c.InferredProfile, "inferred"
	}
	c.Reason = s.reason(d, c)
	c.ReadReady = c.Reason == ""
	c.WriteReady = c.ReadReady && d.Status == device.StatusActive && !d.IdentityConflict
	c.WriteReason = c.Reason
	if c.ReadReady && !c.WriteReady {
		c.WriteReason = ReasonDevicePending
	}
	if d.IdentityConflict {
		c.WriteReason = "identity_conflict"
	}
	return c
}

func (s *Connections) reason(d device.Device, c Connection) string {
	switch {
	case d.Status != device.StatusActive && d.Status != device.StatusPending:
		return ReasonDeviceUnavailable
	case c.Profile == "":
		return ReasonProfileUnknown
	}
	if _, err := netip.ParseAddr(d.IP); err != nil {
		return ReasonAddressInvalid
	}
	if cred := s.credentials(c.Profile); cred.Username == "" || cred.Password == "" {
		return ReasonCredentialsMissing
	}
	return ""
}

// credentials merges the profile override over the default, field by field.
func (s *Connections) credentials(profile string) Credentials {
	c := s.cfg.Default
	if o, ok := s.cfg.Profiles[profile]; ok {
		if o.Username != "" {
			c.Username = o.Username
		}
		if o.Password != "" {
			c.Password = o.Password
		}
		if o.EnablePassword != "" {
			c.EnablePassword = o.EnablePassword
		}
	}
	return c
}

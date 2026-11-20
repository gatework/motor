package access

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/platform"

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
	HostKeyPolicy  connector.HostKeyPolicy
	KnownHosts     string
	LoginTimeout   time.Duration
	CommandTimeout time.Duration
}

// ConnectionSetting is an operator's override of how to reach a device.
type ConnectionSetting struct {
	DeviceID  int64 `gorm:"primaryKey"`
	Profile   string
	Protocol  connector.Protocol
	Port      int
	Version   int64
	UpdatedBy *int64
	UpdatedAt time.Time
}

// TableName implements gorm's tabler.
func (ConnectionSetting) TableName() string { return "device_connections" }

// Connection is the effective way to reach a device and whether it is ready.
type Connection struct {
	DeviceID        int64              `json:"deviceId"`
	Profile         string             `json:"profile"`
	ProfileSource   string             `json:"profileSource"` // manual, inferred or ""
	InferredProfile string             `json:"inferredProfile"`
	Protocol        connector.Protocol `json:"protocol"`
	Port            int                `json:"port"`
	Version         int64              `json:"version"`
	ReadReady       bool               `json:"readReady"`
	WriteReady      bool               `json:"writeReady"`
	Reason          string             `json:"reason"`
}

// ConnectionInput changes a device's connection override. An empty profile
// returns to inference.
type ConnectionInput struct {
	Version  int64              `json:"version"`
	Profile  string             `json:"profile" binding:"max=32"`
	Protocol connector.Protocol `json:"protocol" binding:"required,oneof=ssh telnet"`
	Port     int                `json:"port" binding:"min=0,max=65535"`
}

// Target is a resolved, ready device: everything needed to open a session.
// It holds credentials and must never be logged or stored.
type Target struct {
	Device   device.Device
	Profile  string
	Platform platform.Platform
	Config   connector.ConnectionConfig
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
		cfg.HostKeyPolicy = connector.HostKeyStrict
	}
	return &Connections{db: db, devices: devices, profiles: NewProfiles(), cfg: cfg}
}

// Profiles lists every profile an operator may choose.
func (s *Connections) Profiles() []string { return s.profiles.Names() }

// Effective returns the connection a device would use now.
func (s *Connections) Effective(ctx context.Context, deviceID int64) (Connection, error) {
	d, err := s.devices.Get(ctx, deviceID)
	if err != nil {
		return Connection{}, fmt.Errorf("access: %w", err)
	}
	setting, err := s.setting(ctx, deviceID)
	if err != nil {
		return Connection{}, err
	}
	return s.effective(d, setting), nil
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
	d, err := s.devices.Get(ctx, deviceID)
	if err != nil {
		return Target{}, fmt.Errorf("access: %w", err)
	}
	setting, err := s.setting(ctx, deviceID)
	if err != nil {
		return Target{}, err
	}
	c := s.effective(d, setting)
	ready := c.ReadReady
	if mode == ModeWrite {
		ready = c.WriteReady
	}
	if !ready {
		return Target{}, ErrNotReady.WithMessage("设备尚不具备连接条件: " + c.Reason)
	}
	p, err := s.profiles.Lookup(c.Profile)
	if err != nil {
		return Target{}, fmt.Errorf("%w: %w", ErrUnknownProfile, err)
	}
	cred := s.credentials(c.Profile)
	return Target{
		Device: d, Profile: c.Profile, Platform: p,
		Config: connector.ConnectionConfig{
			Host: d.IP, Port: c.Port, Protocol: c.Protocol,
			Username: cred.Username, Password: cred.Password, EnablePassword: cred.EnablePassword,
			HostKeyPolicy: s.cfg.HostKeyPolicy, KnownHosts: s.cfg.KnownHosts,
			LoginTimeout: s.cfg.LoginTimeout, CommandTimeout: s.cfg.CommandTimeout,
		},
	}, nil
}

// Open connects a session to target. The caller closes it.
func Open(ctx context.Context, t Target) (*connector.Device, error) {
	d, err := connector.New(t.Platform, t.Config)
	if err != nil {
		return nil, fmt.Errorf("access: new session %s: %w", t.Device.IP, err)
	}
	if err := d.Connect(ctx); err != nil {
		return nil, fmt.Errorf("access: connect %s: %w", t.Device.IP, err)
	}
	return d, nil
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
		Protocol:        connector.ProtocolSSH,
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
	c.ReadReady = c.Reason == "" && (d.Status == device.StatusActive || d.Status == device.StatusPending)
	c.WriteReady = c.Reason == "" && d.Status == device.StatusActive
	if c.Reason == "" && !c.ReadReady {
		c.Reason = ReasonDeviceUnavailable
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

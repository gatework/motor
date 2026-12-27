// Package assurance correlates network observations for diagnosis and change review.
package assurance

import (
	"context"
	"time"

	"github.com/hibiken/asynq"
	"gorm.io/gorm"

	"github.com/gatework/go-zabbix"
	"github.com/gatework/motor/internal/netops/device"
)

// Binding belongs to one device incarnation. A manual choice always takes precedence.
type Binding struct {
	ID           int64             `json:"id"`
	DeviceID     int64             `json:"deviceId"`
	Generation   int64             `json:"generation"`
	Port         string            `json:"port"`
	NetdiscoPort string            `json:"netdiscoPort"`
	Endpoint     string            `json:"endpoint,omitempty"`
	VRF          string            `json:"vrf,omitempty"`
	HostID       string            `json:"hostId"`
	Items        map[string]string `json:"items" gorm:"serializer:json;type:jsonb"`
	Template     string            `json:"template"`
	State        string            `json:"state"`
	Version      int64             `json:"version"`
	UpdatedBy    *int64            `json:"updatedBy"`
	UpdatedAt    time.Time         `json:"updatedAt"`
}

// TableName implements gorm's tabler.
func (Binding) TableName() string { return "port_bindings" }

// Evidence keeps source time separate from the time the check ran.
type Evidence struct {
	VRF        string            `json:"vrf,omitempty"`
	Source     string            `json:"source"`
	Port       string            `json:"port"`
	Result     string            `json:"result"`
	Reason     string            `json:"reason,omitempty"`
	ObservedAt *time.Time        `json:"observedAt,omitempty"`
	Endpoints  []string          `json:"endpoints,omitempty"`
	Samples    map[string]string `json:"samples,omitempty"`
	Alerts     []string          `json:"alerts,omitempty"`
}

// Results distinguish confirmed loss from insufficient evidence.
const (
	Pass     = "pass"
	Unknown  = "unknown"
	Degraded = "degraded"
	Skipped  = "not_required"
)

// Config controls freshness and read-only polling.
type Config struct {
	MaxAge, Interval, Timeout   time.Duration
	Rules                       []string
	DiscoveryKey, MonitoringKey string
}

// Enqueuer schedules durable read-only assessments.
type Enqueuer interface {
	EnqueueContext(ctx context.Context, task *asynq.Task, opts ...asynq.Option) (*asynq.TaskInfo, error)
}

// Service uses application-owned connections.
type Service struct {
	db      *gorm.DB
	source  *device.Netdisco
	client  *zabbix.Client
	cfg     Config
	tasks   Enqueuer
	locate  func(context.Context, Query) ([]Location, error)
	allowed func(context.Context, int64, string) (bool, error)
}

// New returns an evaluator. Missing providers are valid until their evidence is required.
func New(db *gorm.DB, source *device.Netdisco, client *zabbix.Client, cfg Config) *Service {
	if cfg.MaxAge <= 0 {
		cfg.MaxAge = 5 * time.Minute
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Minute
	}
	if cfg.Interval <= 0 {
		cfg.Interval = 5 * time.Second
	}
	return &Service{db: db, source: source, client: client, cfg: cfg}
}

// Timeout reserves worker and lease time for one post-change recheck.
func (s *Service) Timeout() time.Duration { return s.cfg.Timeout }

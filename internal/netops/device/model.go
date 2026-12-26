package device

import (
	"time"

	"github.com/lib/pq"
)

// Status is an operator's view of whether a device is in service.
type Status string

// Statuses.
const (
	StatusPending     Status = "pending"
	StatusActive      Status = "active"
	StatusMaintenance Status = "maintenance"
	StatusDisabled    Status = "disabled"
	StatusRetired     Status = "retired"
)

// Source says who owns a derived field: sync recomputes "auto" fields and
// leaves "manual" ones alone.
type Source string

// Sources.
const (
	SourceAuto   Source = "auto"
	SourceManual Source = "manual"
)

// Device is a network element in the inventory.
type Device struct {
	ID int64 `json:"id"`

	// A conflicting observation never replaces an approved serial silently.
	IdentityGeneration int64  `json:"identityGeneration" gorm:"default:1"`
	IdentityConflict   bool   `json:"identityConflict"`
	PendingSerial      string `json:"pendingSerial"`

	// Discovered facts, updated by successful, unambiguous syncs.
	IP               string         `json:"ip"`
	Name             string         `json:"name"`
	Hostname         string         `json:"hostname"`
	Serial           string         `json:"serial"`
	Vendor           string         `json:"vendor"`
	Model            string         `json:"model"`
	OS               string         `json:"os"`
	OSVersion        string         `json:"osVersion"`
	Location         string         `json:"location"`
	Contact          string         `json:"contact"`
	Description      string         `json:"description"`
	MAC              string         `json:"mac"`
	SourceTags       pq.StringArray `json:"sourceTags" gorm:"type:text[];default:'{}'"`
	FirstSeenAt      *time.Time     `json:"firstSeenAt"`
	LastDiscoveredAt *time.Time     `json:"lastDiscoveredAt"`
	LastSyncedAt     *time.Time     `json:"lastSyncedAt"`

	// Operator-owned fields.
	GroupName            string         `json:"group" gorm:"->;-:migration"`
	GroupID              *int64         `json:"groupId"`
	GroupSource          Source         `json:"groupSource"`
	Role                 string         `json:"role"`
	Type                 string         `json:"type"`
	ClassificationSource Source         `json:"classificationSource"`
	Status               Status         `json:"status"`
	Owner                string         `json:"owner"`
	ContactEmail         string         `json:"contactEmail"`
	ContactPhone         string         `json:"contactPhone"`
	Tags                 pq.StringArray `json:"tags" gorm:"type:text[];default:'{}'"`
	Notes                string         `json:"notes"`

	Version   int64     `json:"version"`
	CreatedBy *int64    `json:"-"`
	UpdatedBy *int64    `json:"-"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// TableName implements gorm's tabler.
func (Device) TableName() string { return "devices" }

// Group is an operator-defined folder of devices.
type Group struct {
	ID          int64     `json:"id"`
	ParentID    *int64    `json:"parentId"`
	Code        string    `json:"code"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Marker      string    `json:"marker"`
	Enabled     bool      `json:"enabled"`
	Position    int       `json:"position"`
	Version     int64     `json:"version"`
	CreatedBy   *int64    `json:"-"`
	UpdatedBy   *int64    `json:"-"`
	CreatedAt   time.Time `json:"createdAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

// TableName implements gorm's tabler.
func (Group) TableName() string { return "device_groups" }

// SyncState is the single row describing the Netdisco synchronisation.
type SyncState struct {
	RunID         int64      `json:"runId"`
	ID            int16      `json:"-"`
	Status        SyncStatus `json:"status"`
	RequestedBy   *int64     `json:"requestedBy"`
	RequestedAt   *time.Time `json:"requestedAt"`
	StartedAt     *time.Time `json:"startedAt"`
	FinishedAt    *time.Time `json:"finishedAt"`
	LastSuccessAt *time.Time `json:"lastSuccessAt"`
	Imported      int        `json:"imported"`
	Updated       int        `json:"updated"`
	Total         int        `json:"total"`
	Message       string     `json:"message"`
}

// TableName implements gorm's tabler.
func (SyncState) TableName() string { return "device_sync" }

// SyncStatus is the state of the synchronisation.
type SyncStatus string

// Sync statuses.
const (
	SyncIdle      SyncStatus = "idle"
	SyncQueued    SyncStatus = "queued"
	SyncRunning   SyncStatus = "running"
	SyncSucceeded SyncStatus = "succeeded"
	SyncFailed    SyncStatus = "failed"
)

package firemon

import (
	"encoding/json"
	"time"

	"github.com/lib/pq"
)

// CollectionKind is what a collection does on each firemon.
type CollectionKind string

// Collection kinds.
const (
	CollectLoginTest CollectionKind = "login_test" // open and close a read-only session
	CollectCapture   CollectionKind = "capture"    // read the running configuration
)

// CollectionStatus is the state of a collection.
type CollectionStatus string

// Collection statuses.
const (
	CollectionQueued          CollectionStatus = "queued"
	CollectionRunning         CollectionStatus = "running"
	CollectionSucceeded       CollectionStatus = "succeeded"
	CollectionPartiallyFailed CollectionStatus = "partially_failed"
	CollectionFailed          CollectionStatus = "failed"
	CollectionCancelled       CollectionStatus = "cancelled"
)

// TargetStatus is the state of one firewall in a collection.
type TargetStatus string

// Target statuses.
const (
	TargetPending   TargetStatus = "pending"
	TargetRunning   TargetStatus = "running"
	TargetSucceeded TargetStatus = "succeeded"
	TargetFailed    TargetStatus = "failed"
	TargetCancelled TargetStatus = "cancelled"
)

// Collection is an operator's request to log in to, or capture the
// configuration of, a set of firewall instances.
type Collection struct {
	BatchKey        string           `json:"batchKey,omitempty"`
	RetryOf         *int64           `json:"retryOf,omitempty"`
	Attempt         int              `json:"attempt" gorm:"default:1"`
	ID              int64            `json:"id"`
	Kind            CollectionKind   `json:"kind"`
	Status          CollectionStatus `json:"status"`
	RequestKey      string           `json:"-"`
	PayloadHash     string           `json:"-"`
	CancelRequested bool             `json:"cancelRequested"`
	TargetCount     int              `json:"targetCount"`
	SucceededCount  int              `json:"succeededCount"`
	FailedCount     int              `json:"failedCount"`
	CancelledCount  int              `json:"cancelledCount"`
	CreatedBy       int64            `json:"createdBy"`
	CreatedAt       time.Time        `json:"createdAt"`
	UpdatedAt       time.Time        `json:"updatedAt"`
	FinishedAt      *time.Time       `json:"finishedAt"`
}

// TableName implements gorm's tabler.
func (Collection) TableName() string { return "firemon_collections" }

// CollectionTarget is one instance of a collection.
type CollectionTarget struct {
	ID           int64        `json:"id"`
	CollectionID int64        `json:"collectionId"`
	InstanceID   int64        `json:"instanceId"`
	DeviceID     int64        `json:"deviceId"`
	Status       TargetStatus `json:"status"`
	ErrorCode    string       `json:"errorCode"`
	SnapshotID   *int64       `json:"snapshotId"`
	StartedAt    *time.Time   `json:"startedAt"`
	FinishedAt   *time.Time   `json:"finishedAt"`
}

// TableName implements gorm's tabler.
func (CollectionTarget) TableName() string { return "firemon_collection_targets" }

// Request is a saved access request. Rows holds []Row as JSON.
type Request struct {
	ID        int64           `json:"id"`
	Title     string          `json:"title"`
	DomainID  int64           `json:"domainId"`
	Rows      json.RawMessage `json:"rows,omitempty"`
	RowCount  int             `json:"rowCount"`
	Version   int64           `json:"version"`
	CreatedBy int64           `json:"createdBy"`
	CreatedAt time.Time       `json:"createdAt"`
	UpdatedAt time.Time       `json:"updatedAt"`
}

// TableName implements gorm's tabler.
func (Request) TableName() string { return "firemon_requests" }

// Analysis evaluates one version of a request against the current
// snapshots of its domain. Basis maps instance ID to the snapshot used.
type Analysis struct {
	ID             int64           `json:"id"`
	RequestID      int64           `json:"requestId"`
	RequestVersion int64           `json:"requestVersion"`
	DomainID       int64           `json:"domainId"`
	Status         JobStatus       `json:"status"`
	RequestKey     string          `json:"-"`
	PayloadHash    string          `json:"-"`
	Basis          json.RawMessage `json:"basis"`
	Summary        json.RawMessage `json:"summary"`
	Result         json.RawMessage `json:"result,omitempty"`
	ErrorCode      string          `json:"errorCode"`
	CreatedBy      int64           `json:"createdBy"`
	CreatedAt      time.Time       `json:"createdAt"`
	StartedAt      *time.Time      `json:"startedAt"`
	FinishedAt     *time.Time      `json:"finishedAt"`
}

// TableName implements gorm's tabler.
func (Analysis) TableName() string { return "firemon_analyses" }

// Draft is a proposed policy change designed from an analysis. It is a
// review artifact; nothing is pushed to devices.
type Draft struct {
	ID          int64           `json:"id"`
	AnalysisID  int64           `json:"analysisId"`
	Title       string          `json:"title"`
	Notes       string          `json:"notes"`
	RowKeys     pq.StringArray  `json:"rowKeys" gorm:"type:text[]"`
	Status      JobStatus       `json:"status"`
	RequestKey  string          `json:"-"`
	PayloadHash string          `json:"-"`
	Basis       json.RawMessage `json:"basis"`
	Result      json.RawMessage `json:"result,omitempty"`
	ErrorCode   string          `json:"errorCode"`
	Version     int64           `json:"version"`
	CreatedBy   int64           `json:"createdBy"`
	CreatedAt   time.Time       `json:"createdAt"`
	UpdatedAt   time.Time       `json:"updatedAt"`
	StartedAt   *time.Time      `json:"startedAt"`
	FinishedAt  *time.Time      `json:"finishedAt"`
}

// TableName implements gorm's tabler.
func (Draft) TableName() string { return "firemon_drafts" }

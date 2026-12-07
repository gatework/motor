package firemon

import (
	"encoding/json"
	"time"

	"github.com/lib/pq"
)

// JobStatus is the state of an import, analysis or draft.
type JobStatus string

// Job statuses. Succeeded, failed and cancelled are final.
const (
	JobQueued     JobStatus = "queued"
	JobRunning    JobStatus = "running"
	JobCancelling JobStatus = "cancelling"
	JobSucceeded  JobStatus = "succeeded"
	JobFailed     JobStatus = "failed"
	JobCancelled  JobStatus = "cancelled"
)

// Final reports whether the job has ended.
func (s JobStatus) Final() bool {
	return s == JobSucceeded || s == JobFailed || s == JobCancelled
}

// Domain separates address spaces; a policy query considers the firewalls
// of one domain.
type Domain struct {
	IgnoredOwnershipRoutes pq.StringArray `json:"ignoredOwnershipRoutes" gorm:"type:text[];default:'{}'"`
	ID                     int64          `json:"id"`
	Name                   string         `json:"name"`
	Description            string         `json:"description"`
	IsDefault              bool           `json:"isDefault"`
	Version                int64          `json:"version"`
	CreatedAt              time.Time      `json:"createdAt"`
	UpdatedAt              time.Time      `json:"updatedAt"`
}

// TableName implements gorm's tabler.
func (Domain) TableName() string { return "firemon_domains" }

// Instance is one policy context of a firemon: an appliance, one of its
// VDOMs or virtual systems, or an offline configuration source. A
// device-backed instance belongs to its appliance's cluster.
type Instance struct {
	ZoneNotes               json.RawMessage `json:"-" gorm:"default:'{}'"`
	ExplicitProtection      bool            `json:"-"`
	ZoneExclusions          json.RawMessage `json:"-" gorm:"default:'{}'"`
	BasisObservedAt         *time.Time      `json:"basisObservedAt"`
	LastIncompleteCaptureAt *time.Time      `json:"-"`
	LatestSnapshotID        *int64          `json:"-"`
	LastObservedAt          *time.Time      `json:"lastObservedAt"`
	LastOrigin              Origin          `json:"lastOrigin"`
	PolicyContextID         int64           `json:"policyContextId"`
	ArchivedAt              *time.Time      `json:"archivedAt"`
	ID                      int64           `json:"id"`
	DeviceID                *int64          `json:"deviceId"`
	ClusterID               *int64          `json:"clusterId"`
	DomainID                int64           `json:"domainId"`
	Name                    string          `json:"name"`
	Vendor                  string          `json:"vendor"`
	Context                 string          `json:"context"`
	ProtectedZones          pq.StringArray  `json:"protectedZones" gorm:"type:text[]"`
	ProtectedNetworks       pq.StringArray  `json:"protectedNetworks" gorm:"type:text[]"`
	ZoneBindings            json.RawMessage `json:"-" gorm:"default:'{}'"`
	CurrentSnapshotID       *int64          `json:"currentSnapshotId"`
	Version                 int64           `json:"version"`
	CreatedBy               *int64          `json:"-"`
	UpdatedBy               *int64          `json:"-"`
	CreatedAt               time.Time       `json:"createdAt"`
	UpdatedAt               time.Time       `json:"updatedAt"`
}

// TableName implements gorm's tabler.
func (Instance) TableName() string { return "firemon_instances" }

// Origin says how a snapshot's configuration was obtained.
type Origin string

// Origins.
const (
	OriginImport  Origin = "import"
	OriginCapture Origin = "capture"
)

// Snapshot is one parsed configuration of an instance. The graph is an
// immutable file named by Revision in the snapshot directory.
type Snapshot struct {
	ID              int64           `json:"id"`
	InstanceID      int64           `json:"instanceId"`
	Revision        string          `json:"revision"`
	Origin          Origin          `json:"origin"`
	Vendor          string          `json:"vendor"`
	Context         string          `json:"context"`
	Software        string          `json:"software"`
	ParserVersion   string          `json:"parserVersion"`
	SemanticDigest  string          `json:"semanticDigest"`
	SourceDigest    string          `json:"sourceDigest"`
	SourceBytes     int             `json:"sourceBytes"`
	Complete        bool            `json:"complete"`
	Current         bool            `json:"current" gorm:"-"`
	DiagnosticCount int             `json:"diagnosticCount"`
	Diagnostics     json.RawMessage `json:"diagnostics,omitempty"`
	ObjectCounts    json.RawMessage `json:"objectCounts"`
	Networks        pq.StringArray  `json:"-" gorm:"type:text[]"`
	ZoneNetworks    json.RawMessage `json:"-"`
	CapturedAt      *time.Time      `json:"capturedAt"`
	CreatedAt       time.Time       `json:"createdAt"`
}

// TableName implements gorm's tabler.
func (Snapshot) TableName() string { return "firemon_snapshots" }

// Object is one native object of a snapshot, projected for browsing.
type Object struct {
	Evidence   json.RawMessage `json:"evidence,omitempty"`
	ID         int64           `json:"id"`
	SnapshotID int64           `json:"snapshotId"`
	Kind       Kind            `json:"kind"`
	NativeID   string          `json:"nativeId"`
	Name       string          `json:"name"`
	Scope      string          `json:"scope"`
	Position   int             `json:"position"`
	Disabled   bool            `json:"disabled"`
	Summary    string          `json:"summary"`
	Detail     json.RawMessage `json:"detail,omitempty"`
}

// TableName implements gorm's tabler.
func (Object) TableName() string { return "firemon_objects" }

// ObjectRef is one resolved reference from an object to another.
type ObjectRef struct {
	SnapshotID int64  `json:"snapshotId"`
	FromID     int64  `gorm:"primaryKey" json:"fromId"`
	ToID       int64  `gorm:"primaryKey" json:"toId"`
	Role       string `gorm:"primaryKey" json:"role"`
}

// TableName implements gorm's tabler.
func (ObjectRef) TableName() string { return "firemon_object_refs" }

// Import is an uploaded configuration waiting to be parsed into a snapshot.
type Import struct {
	ExpectedSnapshotID *int64     `json:"-"`
	ID                 int64      `json:"id"`
	InstanceID         int64      `json:"instanceId"`
	Status             JobStatus  `json:"status"`
	RequestKey         string     `json:"-"`
	PayloadHash        string     `json:"-"`
	Filename           string     `json:"filename"`
	Complete           bool       `json:"complete"`
	CapturedAt         *time.Time `json:"capturedAt"`
	Source             string     `json:"-"`
	SourceBytes        int        `json:"sourceBytes"`
	SnapshotID         *int64     `json:"snapshotId"`
	ErrorCode          string     `json:"errorCode"`
	CreatedBy          int64      `json:"createdBy"`
	CreatedAt          time.Time  `json:"createdAt"`
	StartedAt          *time.Time `json:"startedAt"`
	FinishedAt         *time.Time `json:"finishedAt"`
}

// TableName implements gorm's tabler.
func (Import) TableName() string { return "firemon_imports" }

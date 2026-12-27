package fabric

import (
	"encoding/json"
	"time"

	"github.com/lib/pq"

	"github.com/gatework/fabric/observation"
)

// Fabric is a VXLAN/EVPN fabric, normally one per site.
type Fabric struct {
	ID                int64     `json:"id"`
	Code              string    `json:"code"`
	Name              string    `json:"name"`
	Description       string    `json:"description"`
	CollectionEnabled bool      `json:"collectionEnabled"`
	RuntimeMinutes    int       `json:"runtimeMinutes"`
	ConfigMinutes     int       `json:"configMinutes"`
	Version           int64     `json:"version"`
	CreatedBy         *int64    `json:"-"`
	UpdatedBy         *int64    `json:"-"`
	CreatedAt         time.Time `json:"createdAt"`
	UpdatedAt         time.Time `json:"updatedAt"`
}

// TableName implements gorm's tabler.
func (Fabric) TableName() string { return "fabrics" }

// RuleSet is the single row versioning the membership rules.
type RuleSet struct {
	ID        int16     `json:"-"`
	Version   int64     `json:"version"`
	UpdatedBy *int64    `json:"-"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// TableName implements gorm's tabler.
func (RuleSet) TableName() string { return "fabric_rule_sets" }

// Rule maps device names matching Pattern (case-insensitive regular
// expression) to a fabric.
type Rule struct {
	ID       int64  `json:"-"`
	FabricID int64  `json:"fabricId"`
	Pattern  string `json:"pattern"`
	Position int    `json:"-"`
	Enabled  bool   `json:"enabled"`
}

// TableName implements gorm's tabler.
func (Rule) TableName() string { return "fabric_rules" }

// MemberSource says whether a membership follows the rules or an operator.
type MemberSource string

// Member sources.
const (
	SourceAuto   MemberSource = "auto"
	SourceManual MemberSource = "manual"
)

// MemberStatus is how a membership was decided.
type MemberStatus string

// Member statuses.
const (
	StatusMatched   MemberStatus = "matched"
	StatusConflict  MemberStatus = "conflict" // rules of two fabrics match
	StatusUnmatched MemberStatus = "unmatched"
	StatusManual    MemberStatus = "manual"
)

// Member is the fabric of one leaf, border or spine.
type Member struct {
	ExecutionOwner          string       `json:"execution_owner" gorm:"default:unassigned"`
	OwnerIdentityGeneration int64        `json:"-"`
	Generation              int64        `gorm:"->" json:"generation"`
	DeviceID                int64        `gorm:"primaryKey"`
	FabricID                *int64       `json:"fabricId"`
	Source                  MemberSource `json:"source"`
	Status                  MemberStatus `json:"status"`
	RuleVersion             int64        `json:"ruleVersion"`
	Version                 int64        `json:"version"`
	UpdatedBy               *int64       `json:"-"`
	UpdatedAt               time.Time    `json:"updatedAt"`
}

// TableName implements gorm's tabler.
func (Member) TableName() string { return "fabric_members" }

// Observation is the latest usable evidence of one dimension of one device.
type Observation struct {
	FabricID            int64           `json:"fabricId"`
	MemberGeneration    int64           `json:"memberGeneration"`
	IdentityGeneration  int64           `json:"identityGeneration"`
	AttemptCollectionID *int64          `json:"attemptCollectionId"`
	DeviceID            int64           `gorm:"primaryKey"`
	Dimension           string          `gorm:"primaryKey"`
	Status              string          `json:"status"`
	Data                json.RawMessage `gorm:"column:observation;serializer:json"`
	ObservedAt          time.Time       `json:"observedAt"`
	CollectionID        *int64          `json:"collectionId"`
	AttemptedAt         time.Time       `json:"attemptedAt"`
	AttemptStatus       string          `json:"attemptStatus"`
}

// TableName implements gorm's tabler.
func (Observation) TableName() string { return "fabric_observations" }

// Mode selects which dimensions a collection reads.
type Mode string

// Collection modes.
const (
	ModeAll           Mode = "all"
	ModeRuntime       Mode = "runtime"
	ModeConfiguration Mode = "configuration"
)

// Trigger is why a collection was queued.
type Trigger string

// Collection triggers.
const (
	TriggerManual    Trigger = "manual"
	TriggerScheduled Trigger = "scheduled"
	TriggerChange    Trigger = "change"
)

// CollectionStatus is the state of a collection.
type CollectionStatus string

// Collection statuses.
const (
	CollectionQueued    CollectionStatus = "queued"
	CollectionRunning   CollectionStatus = "running"
	CollectionSucceeded CollectionStatus = "succeeded"
	CollectionPartial   CollectionStatus = "partial"
	CollectionFailed    CollectionStatus = "failed"
)

// Collection is one run of evidence collection over a fabric.
type Collection struct {
	ID            int64            `json:"id"`
	FabricID      int64            `json:"fabricId"`
	Mode          Mode             `json:"mode"`
	Trigger       Trigger          `json:"trigger"`
	Status        CollectionStatus `json:"status"`
	RequestKey    *string          `json:"-"`
	CreatedBy     *int64           `json:"createdBy"`
	TargetCount   int              `json:"targetCount"`
	CompleteCount int              `json:"completeCount"`
	PartialCount  int              `json:"partialCount"`
	FailedCount   int              `json:"failedCount"`
	ErrorCode     string           `json:"errorCode"`
	CreatedAt     time.Time        `json:"createdAt"`
	StartedAt     *time.Time       `json:"startedAt"`
	FinishedAt    *time.Time       `json:"finishedAt"`
}

// TableName implements gorm's tabler.
func (Collection) TableName() string { return "fabric_collections" }

// TargetStatus is the state of one device of a collection.
type TargetStatus string

// Collection target statuses.
const (
	TargetPending  TargetStatus = "pending"
	TargetRunning  TargetStatus = "running"
	TargetComplete TargetStatus = "complete"
	TargetPartial  TargetStatus = "partial"
	TargetFailed   TargetStatus = "failed"
)

// CollectionTarget is one device of a collection.
type CollectionTarget struct {
	MemberGeneration   int64               `json:"memberGeneration"`
	IdentityGeneration int64               `json:"identityGeneration"`
	Capacity           []observation.Usage `json:"capacity" gorm:"serializer:json;type:jsonb"`
	ID                 int64               `json:"id"`
	CollectionID       int64               `json:"-"`
	DeviceID           int64               `json:"deviceId"`
	DeviceIP           string              `json:"deviceIp"`
	DeviceName         string              `json:"deviceName"`
	Status             TargetStatus        `json:"status"`
	ErrorCode          string              `json:"errorCode"`
	StartedAt          *time.Time          `json:"startedAt"`
	FinishedAt         *time.Time          `json:"finishedAt"`
}

// TableName implements gorm's tabler.
func (CollectionTarget) TableName() string { return "fabric_collection_targets" }

// Assessment is one distinct result of assessing a fabric's evidence.
type Assessment struct {
	ID            int64           `json:"id"`
	FabricID      int64           `json:"fabricId"`
	CollectionID  *int64          `json:"collectionId"`
	ResultHash    string          `json:"-"`
	Complete      bool            `json:"complete"`
	Highest       string          `json:"highest"`
	Counts        map[string]int  `json:"counts" gorm:"serializer:json"`
	FindingCount  int             `json:"findingCount"`
	MemberCount   int             `json:"memberCount"`
	ObservedCount int             `json:"observedCount"`
	Skipped       json.RawMessage `json:"skipped" gorm:"serializer:json"`
	CreatedAt     time.Time       `json:"createdAt"`
	CheckedAt     time.Time       `json:"checkedAt"`
}

// TableName implements gorm's tabler.
func (Assessment) TableName() string { return "fabric_assessments" }

// Finding is one finding of an assessment. Data is the NetOps finding.
type Finding struct {
	ID           int64           `json:"id"`
	AssessmentID int64           `json:"assessmentId"`
	DeviceID     *int64          `json:"deviceId"`
	Scope        string          `json:"scope"`
	Rule         string          `json:"rule"`
	Severity     string          `json:"severity"`
	Category     string          `json:"category"`
	Subject      string          `json:"subject"`
	Title        string          `json:"title"`
	Data         json.RawMessage `json:"finding" gorm:"column:finding;serializer:json"`
}

// TableName implements gorm's tabler.
func (Finding) TableName() string { return "fabric_findings" }

// ChangeStatus is the state of a change.
type ChangeStatus string

// Change statuses. Only a draft can be executed.
const (
	ChangeDraft     ChangeStatus = "draft"
	ChangeQueued    ChangeStatus = "queued"
	ChangeRunning   ChangeStatus = "running"
	ChangeSucceeded ChangeStatus = "succeeded"
	ChangeFailed    ChangeStatus = "failed"
	ChangeUncertain ChangeStatus = "uncertain"
	ChangeCancelled ChangeStatus = "cancelled"
)

// Change is an operator-approved increment copied from a standard device
// to target leaves.
type Change struct {
	ReviewDigest    string       `json:"reviewDigest"`
	ApprovedBy      *int64       `json:"approvedBy"`
	WindowStart     *time.Time   `json:"windowStart"`
	WindowEnd       *time.Time   `json:"windowEnd"`
	ID              int64        `json:"id"`
	FabricID        int64        `json:"fabricId"`
	RequestKey      string       `json:"-"`
	PayloadHash     string       `json:"-"`
	Kind            string       `json:"kind"`
	VNI             int          `json:"vni"`
	Direction       string       `json:"direction"`
	SourceDeviceID  *int64       `json:"sourceDeviceId"`
	Status          ChangeStatus `json:"status"`
	CancelRequested bool         `json:"cancelRequested"`
	TargetCount     int          `json:"targetCount"`
	SucceededCount  int          `json:"succeededCount"`
	FailedCount     int          `json:"failedCount"`
	UncertainCount  int          `json:"uncertainCount"`
	CancelledCount  int          `json:"cancelledCount"`
	Version         int64        `json:"version"`
	CreatedBy       int64        `json:"createdBy"`
	ExecutedBy      *int64       `json:"executedBy"`
	CreatedAt       time.Time    `json:"createdAt"`
	UpdatedAt       time.Time    `json:"updatedAt"`
	StartedAt       *time.Time   `json:"startedAt"`
	FinishedAt      *time.Time   `json:"finishedAt"`
}

// TableName implements gorm's tabler.
func (Change) TableName() string { return "fabric_changes" }

// ChangeTargetStatus is the state of one device of a change.
type ChangeTargetStatus string

// Change target statuses.
const (
	ChangeTargetPending   ChangeTargetStatus = "pending"
	ChangeTargetRunning   ChangeTargetStatus = "running"
	ChangeTargetSucceeded ChangeTargetStatus = "succeeded"
	ChangeTargetFailed    ChangeTargetStatus = "failed"
	ChangeTargetUncertain ChangeTargetStatus = "uncertain"
	ChangeTargetCancelled ChangeTargetStatus = "cancelled"
)

// ChangeTarget is one device of a change with its immutable plan.
type ChangeTarget struct {
	AssuranceScope      TargetScope        `json:"assuranceScope" gorm:"serializer:json;type:jsonb"`
	RuntimeResult       string             `json:"runtimeResult" gorm:"default:not_checked"`
	BusinessResult      string             `json:"businessResult" gorm:"default:not_checked"`
	ID                  int64              `json:"id"`
	ChangeID            int64              `json:"-"`
	DeviceID            int64              `json:"deviceId"`
	Position            int                `json:"position"`
	DeviceIP            string             `json:"deviceIp"`
	DeviceName          string             `json:"deviceName"`
	Profile             string             `json:"profile"`
	VLAN                int                `json:"vlan" gorm:"column:vlan"`
	Plan                string             `json:"-"`
	PlanSHA256          string             `json:"planSha256" gorm:"column:plan_sha256"`
	ExpectedFingerprint string             `json:"expectedFingerprint"`
	Commands            pq.StringArray     `json:"commands" gorm:"type:text[]"`
	Rollback            pq.StringArray     `json:"rollback" gorm:"type:text[]"`
	Status              ChangeTargetStatus `json:"status"`
	Attempted           bool               `json:"attempted"`
	Verified            bool               `json:"verified"`
	ErrorCode           string             `json:"errorCode"`
	StartedAt           *time.Time         `json:"startedAt"`
	FinishedAt          *time.Time         `json:"finishedAt"`
}

// TableName implements gorm's tabler.
func (ChangeTarget) TableName() string { return "fabric_change_targets" }

// Receipt is what a device answered to one command of a change.
type Receipt struct {
	WriteUnconfirmed bool      `json:"writeUnconfirmed"`
	ID               int64     `json:"-"`
	TargetID         int64     `json:"targetId"`
	Step             int       `json:"step"`
	Command          string    `json:"command"`
	Output           string    `json:"output"`
	Written          int       `json:"written"`
	Complete         bool      `json:"complete"`
	CreatedAt        time.Time `json:"createdAt"`
}

// TableName implements gorm's tabler.
func (Receipt) TableName() string { return "fabric_change_receipts" }

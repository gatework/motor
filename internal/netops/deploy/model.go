package deploy

import (
	"time"

	"github.com/gatework/motor/internal/netops/access"
)

// Status is the state of a deployment.
type Status string

// Deployment statuses. Draft and scheduled can be edited; queued and later
// cannot.
const (
	StatusReturned        Status = "returned"
	StatusDraft           Status = "draft"
	StatusScheduled       Status = "scheduled"
	StatusQueued          Status = "queued"
	StatusRunning         Status = "running"
	StatusSucceeded       Status = "succeeded"
	StatusPartiallyFailed Status = "partially_failed"
	StatusFailed          Status = "failed"
	StatusUncertain       Status = "uncertain"
	StatusCancelled       Status = "cancelled"
)

// TargetStatus is the state of one device in a deployment.
type TargetStatus string

// Target statuses.
const (
	TargetPending   TargetStatus = "pending"
	TargetRunning   TargetStatus = "running"
	TargetSucceeded TargetStatus = "succeeded"
	TargetFailed    TargetStatus = "failed"
	TargetUncertain TargetStatus = "uncertain"
	TargetCancelled TargetStatus = "cancelled"
)

// Deployment is an operator-approved request to push configuration.
type Deployment struct {
	ID              int64      `json:"id"`
	TemplateID      string     `json:"templateId"`
	Risk            string     `json:"risk"`
	Title           string     `json:"title"`
	Status          Status     `json:"status"`
	RequestKey      string     `json:"-"`
	PayloadHash     string     `json:"-"`
	ApprovedBy      *int64     `json:"approvedBy"`
	WindowStart     *time.Time `json:"windowStart"`
	WindowEnd       *time.Time `json:"windowEnd"`
	SourceOrderID   *int64     `json:"sourceOrderId,omitempty"`
	RetryOfID       *int64     `json:"retryOfId"`
	ScheduledAt     *time.Time `json:"scheduledAt"`
	StartedAt       *time.Time `json:"startedAt"`
	FinishedAt      *time.Time `json:"finishedAt"`
	CancelRequested bool       `json:"cancelRequested"`
	TargetCount     int        `json:"targetCount"`
	SucceededCount  int        `json:"succeededCount"`
	FailedCount     int        `json:"failedCount"`
	UncertainCount  int        `json:"uncertainCount"`
	CancelledCount  int        `json:"cancelledCount"`
	Version         int64      `json:"version"`
	CreatedBy       int64      `json:"createdBy"`
	UpdatedBy       *int64     `json:"lastEditorId"`
	CreatedAt       time.Time  `json:"createdAt"`
	UpdatedAt       time.Time  `json:"updatedAt"`
}

// TableName implements gorm's tabler.
func (Deployment) TableName() string { return "deployments" }

// Editable reports whether the deployment can still be changed.
func (d Deployment) Editable() bool { return d.Status == StatusDraft || d.Status == StatusScheduled }

// Target is one device of a deployment with its script.
type Target struct {
	IdentitySnapshot access.Identity `json:"-" gorm:"serializer:json;type:jsonb"`
	Managed          *ManagedPlan    `json:"managed,omitempty" gorm:"serializer:json;type:jsonb"`
	ID               int64           `json:"id"`
	DeploymentID     int64           `json:"deploymentId"`
	DeviceID         int64           `json:"deviceId"`
	DeviceIP         string          `json:"deviceIp"`
	DeviceName       string          `json:"deviceName"`
	DeviceVendor     string          `json:"deviceVendor"`
	DeviceModel      string          `json:"deviceModel"`
	Profile          string          `json:"profile"`
	Script           string          `json:"script"`
	ScriptSHA256     string          `json:"scriptSha256"`
	CommandCount     int             `json:"commandCount"`
	Status           TargetStatus    `json:"status"`
	Attempted        bool            `json:"attempted"`
	CompletedSteps   int             `json:"completedSteps"`
	ErrorCode        string          `json:"errorCode"`
	Output           string          `json:"output,omitempty"`
	StartedAt        *time.Time      `json:"startedAt"`
	FinishedAt       *time.Time      `json:"finishedAt"`
}

// TableName implements gorm's tabler.
func (Target) TableName() string { return "deployment_targets" }

// Receipt is what a device answered to one command.
type Receipt struct {
	WriteUnconfirmed bool      `json:"writeUnconfirmed"`
	ID               int64     `json:"id"`
	TargetID         int64     `json:"-"`
	Step             int       `json:"step"`
	Command          string    `json:"command"`
	Output           string    `json:"output"`
	Written          int       `json:"written"`
	Complete         bool      `json:"complete"`
	CreatedAt        time.Time `json:"createdAt"`
}

// TableName implements gorm's tabler.
func (Receipt) TableName() string { return "deployment_receipts" }

// Event is one operator action on a deployment.
type Event struct {
	ID           int64     `json:"id"`
	DeploymentID int64     `json:"-"`
	ActorID      *int64    `json:"actorId"`
	Action       string    `json:"action"`
	Detail       string    `json:"detail"`
	CreatedAt    time.Time `json:"createdAt"`
}

// TableName implements gorm's tabler.
func (Event) TableName() string { return "deployment_events" }

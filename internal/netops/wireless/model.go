package wireless

import (
	"encoding/json"
	"time"

	"github.com/lib/pq"

	"github.com/gatework/wireless/quality"
)

// CollectionStatus is the state of one collection.
type CollectionStatus string

// Collection statuses. Succeeded means every requested dimension is
// complete; partial means some evidence is usable.
const (
	CollectionQueued    CollectionStatus = "queued"
	CollectionRunning   CollectionStatus = "running"
	CollectionSucceeded CollectionStatus = "succeeded"
	CollectionPartial   CollectionStatus = "partial"
	CollectionFailed    CollectionStatus = "failed"
)

// Triggers say who asked for a collection.
const (
	TriggerManual    = "manual"
	TriggerScheduled = "scheduled"
)

// Details are vendor facts without a column of their own, as the library
// reports them.
type Details map[string]json.RawMessage

// Collection is one read of a wireless controller.
type Collection struct {
	ID           int64             `json:"id"`
	ControllerID int64             `json:"controllerId"`
	Status       CollectionStatus  `json:"status"`
	Trigger      string            `json:"trigger"`
	Dimensions   pq.StringArray    `json:"dimensions" gorm:"type:text[]"`
	APNames      pq.StringArray    `json:"apNames" gorm:"column:ap_names;type:text[]"`
	RequestKey   string            `json:"-"`
	RequestedBy  *int64            `json:"requestedBy"`
	Results      []DimensionResult `json:"results" gorm:"serializer:json;type:jsonb"`
	ErrorCode    string            `json:"errorCode"`
	CreatedAt    time.Time         `json:"createdAt"`
	StartedAt    *time.Time        `json:"startedAt"`
	FinishedAt   *time.Time        `json:"finishedAt"`
}

// TableName implements gorm's tabler.
func (Collection) TableName() string { return "wireless_collections" }

// DimensionResult is the outcome of one dimension in a collection. Issues
// are stable codes only, never device output.
type DimensionResult struct {
	Dimension string   `json:"dimension"`
	Status    string   `json:"status"`
	Count     int      `json:"count"`
	Issues    []string `json:"issues"`
}

// Coverage is the latest outcome of one dimension of a controller.
type Coverage struct {
	ControllerSerialDigest string         `json:"-"`
	ControllerID           int64          `json:"-" gorm:"primaryKey"`
	Dimension              string         `json:"dimension" gorm:"primaryKey"`
	Status                 string         `json:"status"`
	RecordCount            int            `json:"recordCount"`
	Issues                 pq.StringArray `json:"issues" gorm:"type:text[]"`
	CollectionID           *int64         `json:"collectionId"`
	ObservedAt             time.Time      `json:"observedAt"`
	CompleteAt             *time.Time     `json:"completeAt"`
}

// TableName implements gorm's tabler.
func (Coverage) TableName() string { return "wireless_coverage" }

// AccessPoint is an AP of a controller with its operator metadata.
type AccessPoint struct {
	ID            int64      `json:"id"`
	ControllerID  int64      `json:"controllerId"`
	Name          string     `json:"name"`
	APID          string     `json:"apId" gorm:"column:ap_id"`
	Model         string     `json:"model"`
	Serial        string     `json:"serial"`
	GroupName     string     `json:"groupName"`
	MAC           string     `json:"mac"`
	ManagementIP  string     `json:"managementIp"`
	Status        string     `json:"status"`
	OSVersion     string     `json:"osVersion"`
	ClientCount   *int64     `json:"clientCount"`
	UptimeSeconds *int64     `json:"uptimeSeconds"`
	Details       Details    `json:"details" gorm:"serializer:json;type:jsonb"`
	Present       bool       `json:"present"`
	ObservedAt    time.Time  `json:"observedAt"`
	Neighbors     []Neighbor `json:"neighbors" gorm:"serializer:json;type:jsonb"`
	NeighborsAt   *time.Time `json:"neighborsAt"`

	Alias             string    `json:"alias"`
	Location          string    `json:"location"`
	Owner             string    `json:"owner"`
	Notes             string    `json:"notes"`
	NeighborDeviceID  *int64    `json:"neighborDeviceId"`
	NeighborInterface string    `json:"neighborInterface"`
	Version           int64     `json:"version"`
	UpdatedBy         *int64    `json:"-"`
	UpdatedAt         time.Time `json:"updatedAt"`
}

// TableName implements gorm's tabler.
func (AccessPoint) TableName() string { return "wireless_access_points" }

// Neighbor is one LLDP neighbor an AP reported: the candidate uplink
// switch port.
type Neighbor struct {
	LocalInterface    string `json:"localInterface"`
	RemoteChassisID   string `json:"remoteChassisId"`
	RemoteName        string `json:"remoteName"`
	RemoteInterface   string `json:"remoteInterface"`
	ManagementAddress string `json:"managementAddress"`
}

// Radio is one radio of an AP.
type Radio struct {
	ID           int64     `json:"id"`
	ControllerID int64     `json:"controllerId"`
	APName       string    `json:"apName" gorm:"column:ap_name"`
	RadioID      string    `json:"radioId"`
	Band         string    `json:"band"`
	AdminStatus  string    `json:"adminStatus"`
	Status       string    `json:"status"`
	Protocol     string    `json:"protocol"`
	Channel      *int      `json:"channel"`
	ChannelWidth *int64    `json:"channelWidth"`
	NoiseDBm     *float64  `json:"noiseDbm" gorm:"column:noise_dbm"`
	Utilization  *int      `json:"utilization"`
	Details      Details   `json:"details" gorm:"serializer:json;type:jsonb"`
	ObservedAt   time.Time `json:"observedAt"`
}

// TableName implements gorm's tabler.
func (Radio) TableName() string { return "wireless_radios" }

// BSS is one basic service set: an SSID served on a radio.
type BSS struct {
	ID           int64     `json:"id"`
	ControllerID int64     `json:"controllerId"`
	APName       string    `json:"apName" gorm:"column:ap_name"`
	RadioID      string    `json:"radioId"`
	BSSID        string    `json:"bssid" gorm:"column:bssid"`
	SSID         string    `json:"ssid" gorm:"column:ssid"`
	Profile      string    `json:"profile"`
	Status       string    `json:"status"`
	ClientCount  *int64    `json:"clientCount"`
	VLAN         *int      `json:"vlan" gorm:"column:vlan"`
	Details      Details   `json:"details" gorm:"serializer:json;type:jsonb"`
	ObservedAt   time.Time `json:"observedAt"`
}

// TableName implements gorm's tabler.
func (BSS) TableName() string { return "wireless_bsses" }

// LinkQuality is the persisted and JSON representation of an SDK link score.
// The SDK grade's textual encoding has no matching decoder.
type LinkQuality struct {
	Total   int                    `json:"total"`
	Grade   string                 `json:"grade"`
	Factors map[quality.Factor]int `json:"factors"`
	Cause   quality.Cause          `json:"cause,omitempty"`
}

// Client is one wireless station associated with a controller.
type Client struct {
	LinkQuality   *LinkQuality `json:"linkQuality" gorm:"serializer:json;type:jsonb"`
	ID            int64        `json:"id"`
	ControllerID  int64        `json:"controllerId"`
	MAC           string       `json:"mac" gorm:"column:mac"`
	IP            string       `json:"ip" gorm:"column:ip"`
	IPv6          string       `json:"ipv6" gorm:"column:ipv6"`
	Username      string       `json:"username"`
	APName        string       `json:"apName" gorm:"column:ap_name"`
	RadioID       string       `json:"radioId"`
	BSSID         string       `json:"bssid" gorm:"column:bssid"`
	SSID          string       `json:"ssid" gorm:"column:ssid"`
	Band          string       `json:"band"`
	Channel       *int         `json:"channel"`
	Protocol      string       `json:"protocol"`
	Security      string       `json:"security"`
	AuthMethod    string       `json:"authMethod"`
	Status        string       `json:"status"`
	VLAN          *int         `json:"vlan" gorm:"column:vlan"`
	SignalDBm     *float64     `json:"signalDbm" gorm:"column:signal_dbm"`
	RxRateMbps    *float64     `json:"rxRateMbps"`
	TxRateMbps    *float64     `json:"txRateMbps"`
	OnlineSeconds *int64       `json:"onlineSeconds"`
	Details       Details      `json:"details" gorm:"serializer:json;type:jsonb"`
	ObservedAt    time.Time    `json:"observedAt"`
}

// TableName implements gorm's tabler.
func (Client) TableName() string { return "wireless_clients" }

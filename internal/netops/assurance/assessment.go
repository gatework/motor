package assurance

import (
	"time"
)

// Query specifies one search by device port, circuit, endpoint or Fabric segment.
type Query struct {
	RequestKey string `json:"requestKey" binding:"required,uuid"`
	DeviceID   int64  `json:"deviceId" binding:"min=0"`
	Port       string `json:"port" binding:"max=160"`
	Endpoint   string `json:"endpoint" binding:"max=64"`
	CircuitID  int64  `json:"circuitId" binding:"min=0"`
	FabricID   int64  `json:"fabricId" binding:"min=0"`
	VNI        int    `json:"vni" binding:"min=0,max=16777214"`
	VLAN       int    `json:"vlan" binding:"min=0,max=4094"`
	VRF        string `json:"vrf" binding:"max=128"`
}

// ObservationRef identifies a contributing dimension independently of the
// latest attempted read. A failed attempt can leave an older value in place.
type ObservationRef struct {
	Dimension           string    `json:"dimension"`
	CollectionID        int64     `json:"collectionId"`
	ObservedAt          time.Time `json:"observedAt"`
	Status              string    `json:"status"`
	AttemptCollectionID int64     `json:"attemptCollectionId"`
	AttemptedAt         time.Time `json:"attemptedAt"`
	AttemptStatus       string    `json:"attemptStatus"`
}

// Location describes one observed path, including remote and uncertain paths.
type Location struct {
	Observations       []ObservationRef `json:"observations,omitempty"`
	Dimension          string           `json:"dimension,omitempty"`
	IdentityGeneration int64            `json:"identityGeneration,omitempty"`
	MemberGeneration   int64            `json:"memberGeneration,omitempty"`
	CollectionID       int64            `json:"collectionId,omitempty"`
	Source             string           `json:"source,omitempty"`
	Path               string           `json:"path,omitempty"`
	VRF                string           `json:"vrf,omitempty"`
	Bundle             string           `json:"bundle,omitempty"`
	Members            []string         `json:"members,omitempty"`
	Owners             []string         `json:"owners,omitempty"`
	Missing            []string         `json:"missing,omitempty"`
	Conflict           bool             `json:"conflict,omitempty"`
	DeviceID           int64            `json:"deviceId"`
	FabricID           int64            `json:"fabricId,omitempty"`
	VNI                int              `json:"vni,omitempty"`
	VLAN               int              `json:"vlan,omitempty"`
	Port               string           `json:"port"`
	MAC                string           `json:"mac,omitempty"`
	IP                 string           `json:"ip,omitempty"`
	NextHop            string           `json:"nextHop,omitempty"`
	Coverage           string           `json:"coverage,omitempty"`
	ObservedAt         *time.Time       `json:"observedAt,omitempty"`
	Binding            *Binding         `json:"binding,omitempty"`
	Evidence           []Evidence       `json:"evidence"`
}

// Assessment persists the result independently of worker availability.
type Assessment struct {
	ID         int64      `json:"id"`
	Actor      int64      `json:"actor"`
	RequestKey string     `json:"-"`
	Query      Query      `json:"query" gorm:"serializer:json;type:jsonb"`
	Status     string     `json:"status"`
	Result     []Location `json:"result" gorm:"serializer:json;type:jsonb"`
	CreatedAt  time.Time  `json:"createdAt"`
	UpdatedAt  time.Time  `json:"updatedAt"`
}

// TableName implements gorm's tabler.
func (Assessment) TableName() string { return "assurance_assessments" }

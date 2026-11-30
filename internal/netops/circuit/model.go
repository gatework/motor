package circuit

import (
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"time"
)

// Status is where a circuit is in its lifecycle. Terminated is final.
type Status string

// Statuses.
const (
	StatusPlanned    Status = "planned"
	StatusActive     Status = "active"
	StatusSuspended  Status = "suspended"
	StatusTerminated Status = "terminated"
)

// Circuit is a leased line between an A end and a Z end.
type Circuit struct {
	ID            int64    `json:"id"`
	CircuitNo     string   `json:"circuitNo"`
	Name          string   `json:"name"`
	Provider      string   `json:"provider"`
	Category      string   `json:"category"`
	Purpose       string   `json:"purpose"`
	Status        Status   `json:"status"`
	BandwidthMbps *int     `json:"bandwidthMbps"`
	Region        string   `json:"region"`
	Organization  string   `json:"organization"`
	ContractNo    string   `json:"contractNo"`
	InstalledOn   *Date    `json:"installedOn"`
	ExpiresOn     *Date    `json:"expiresOn"`
	Payer         string   `json:"payer"`
	Fee           *string  `json:"fee"`
	Currency      string   `json:"currency"`
	BillingCycle  string   `json:"billingCycle"`
	RouteNotes    string   `json:"routeNotes"`
	Notes         string   `json:"notes"`
	A             Endpoint `json:"aEndpoint" gorm:"embedded;embeddedPrefix:a_"`
	Z             Endpoint `json:"zEndpoint" gorm:"embedded;embeddedPrefix:z_"`

	Version   int64     `json:"version"`
	CreatedBy *int64    `json:"-"`
	UpdatedBy *int64    `json:"-"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// TableName implements gorm's tabler.
func (Circuit) TableName() string { return "circuits" }

// Endpoint is one end of a circuit.
type Endpoint struct {
	DeviceID       *int64  `json:"deviceId"`
	Name           string  `json:"name" binding:"max=160"`
	Address        string  `json:"address" binding:"max=512"`
	Interface      string  `json:"interface" binding:"max=160"`
	IP             *string `json:"ip" binding:"omitempty,ip"`
	ContactName    string  `json:"contactName" binding:"max=128"`
	ContactPhone   string  `json:"contactPhone" binding:"max=64"`
	ZabbixHostID   string  `json:"zabbixHostId" binding:"omitempty,numeric,max=32"`
	ZabbixHostName string  `json:"zabbixHostName" binding:"max=512"`
	ZabbixInItem   string  `json:"zabbixInItem" binding:"omitempty,numeric,max=32"`
	ZabbixOutItem  string  `json:"zabbixOutItem" binding:"omitempty,numeric,max=32"`
}

// items returns the bound in and out item IDs that are set.
func (e Endpoint) items() []string {
	var out []string
	for _, id := range []string{e.ZabbixInItem, e.ZabbixOutItem} {
		if id != "" {
			out = append(out, id)
		}
	}
	return out
}

// Date is a calendar date without a time zone, written as 2006-01-02.
type Date struct {
	time.Time
}

// ParseDate parses a 2006-01-02 date.
func ParseDate(s string) (Date, error) {
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		return Date{}, fmt.Errorf("circuit: date %q: %w", s, err)
	}
	return Date{t}, nil
}

// String formats the date as 2006-01-02; a nil date is empty.
func (d *Date) String() string {
	if d == nil {
		return ""
	}
	return d.Format(time.DateOnly)
}

// MarshalJSON implements json.Marshaler.
func (d *Date) MarshalJSON() ([]byte, error) {
	b, err := json.Marshal(d.String())
	if err != nil {
		return nil, fmt.Errorf("circuit: encode date: %w", err)
	}
	return b, nil
}

// UnmarshalJSON implements json.Unmarshaler.
func (d *Date) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("circuit: decode date: %w", err)
	}
	v, err := ParseDate(s)
	if err != nil {
		return err
	}
	*d = v
	return nil
}

// Value implements driver.Valuer; a nil date is SQL NULL.
func (d *Date) Value() (driver.Value, error) {
	if d == nil {
		return nil, nil //nolint:nilnil // a nil driver.Value is SQL NULL
	}
	return d.String(), nil
}

// Scan implements sql.Scanner.
func (d *Date) Scan(src any) error {
	switch v := src.(type) {
	case time.Time:
		d.Time = v
		return nil
	case string:
		p, err := ParseDate(v)
		*d = p
		return err
	}
	return fmt.Errorf("circuit: cannot scan %T into Date", src)
}

package wireless

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"

	"github.com/gatework/motor/internal/platform/apperr"
	netdevice "github.com/gatework/netops/device"
	sdk "github.com/gatework/wireless"
	"github.com/gatework/wireless/action"
	"github.com/gatework/wireless/vendors/h3c"
)

// ActionSubject binds an operator review to one observed station and controller connection.
type ActionSubject struct {
	ControllerID      int64     `json:"controllerId" binding:"gt=0"`
	MAC               string    `json:"mac" binding:"required"`
	ObservedAt        time.Time `json:"observedAt" binding:"required"`
	Profile           string    `json:"profile"`
	ConnectionVersion int64     `json:"connectionVersion" binding:"gte=0"`
}

// ActionPlan is a station review. Only unblock produces a deployable change.
type ActionPlan struct {
	ActionSubject
	ClientID     int64       `json:"clientId"`
	Kind         action.Kind `json:"kind"`
	APName       string      `json:"apName"`
	SSID         string      `json:"ssid"`
	Mode         string      `json:"mode"`
	Commands     []string    `json:"commands,omitempty"`
	Readback     string      `json:"readback,omitempty"`
	serialDigest string
	change       action.Change
}

var (
	errActionUnsupported = apperr.New(apperr.KindInvalid, "wireless.action_unsupported", "控制器不支持此操作")
	// ErrActionStale requires a fresh operator review.
	ErrActionStale = apperr.New(apperr.KindConflict, "wireless.action_stale", "客户端记录或控制器连接已变化，请重新采集并核对")
	errUnverified  = errors.New("wireless: station state could not be verified")
)

// PlanAction loads current inventory. Disconnect and block are human-review-only.
func (s *Service) PlanAction(ctx context.Context, clientID int64, kind action.Kind) (ActionPlan, error) {
	if !kind.Valid() {
		return ActionPlan{}, errActionUnsupported
	}
	var c Client
	if err := s.db.WithContext(ctx).Take(&c, clientID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ActionPlan{}, ErrClientNotFound
		}
		return ActionPlan{}, fmt.Errorf("wireless: action client: %w", err)
	}
	d, err := s.controller(ctx, c.ControllerID)
	if err != nil {
		return ActionPlan{}, err
	}
	conn, err := s.connections.Effective(ctx, d.ID)
	if err != nil {
		return ActionPlan{}, fmt.Errorf("wireless: action connection: %w", err)
	}
	mac, err := sdk.ParseMAC(c.MAC)
	if err != nil || mac.IsZero() || !mac.Unicast() {
		return ActionPlan{}, ErrActionStale
	}
	subject := ActionSubject{ControllerID: d.ID, MAC: mac.String(), ObservedAt: c.ObservedAt,
		Profile: conn.Profile, ConnectionVersion: conn.Version}
	p := ActionPlan{ActionSubject: subject, ClientID: c.ID, Kind: kind, Mode: "manualReview", APName: c.APName, SSID: c.SSID}
	if kind != action.KindUnblock {
		return p, nil
	}
	if conn.Profile != h3c.Platform || !conn.WriteReady {
		return ActionPlan{}, errActionUnsupported
	}
	coverage, err := s.clientCoverage(ctx, []int64{d.ID})
	if err != nil {
		return ActionPlan{}, err
	}
	ev := coverage[d.ID]
	if ev.Status != "complete" || ev.Stale || ev.CompleteAt == nil || !ev.CompleteAt.Equal(c.ObservedAt) || !ev.ObservedAt.Equal(c.ObservedAt) {
		return ActionPlan{}, ErrActionStale
	}
	if ev.ControllerSerialDigest == "" || ev.ControllerSerialDigest != serialDigest(d.Serial) {
		return ActionPlan{}, ErrActionStale
	}
	p.serialDigest = ev.ControllerSerialDigest
	addr, err := netip.ParseAddr(d.IP)
	if err != nil {
		return ActionPlan{}, ErrActionStale
	}
	change, err := action.Render(action.Request{Kind: kind, MAC: mac, Device: netdevice.Device{ID: strconv.FormatInt(d.ID, 10), Mgmt: addr, Platform: conn.Profile}}, h3c.New(h3c.Options{}))
	if err != nil {
		return ActionPlan{}, fmt.Errorf("wireless: render restoration: %w", err)
	}
	p.Mode, p.Commands, p.Readback, p.change = "approvalRequired", change.Script.Commands, change.Script.Readback, change
	return p, nil
}

// Matches checks the reviewed identity and evidence timestamp.
func (p ActionPlan) Matches(subject ActionSubject) bool {
	return p.ControllerID == subject.ControllerID && p.MAC == subject.MAC && p.ObservedAt.Equal(subject.ObservedAt) && p.Profile == subject.Profile && p.ConnectionVersion == subject.ConnectionVersion
}

// ReadCommand reads a complete command reply through the leased controller session.
type ReadCommand func(context.Context, string) (string, error)

// CheckBefore reads the static list and returns whether restoration is already
// satisfied, or a verifier to run on the same controller after the approved write.
func (p ActionPlan) CheckBefore(ctx context.Context, read ReadCommand) (bool, func(context.Context) error, error) {
	if p.change.Action != action.KindUnblock {
		return false, nil, errActionUnsupported
	}
	before, err := p.observe(ctx, read)
	if err != nil {
		return false, nil, err
	}
	if p.change.Satisfied(before) {
		return true, nil, nil
	}
	verify := func(ctx context.Context) error {
		after, err := p.observe(ctx, read)
		if err != nil {
			return err
		}
		if !p.change.Effective(before, after) {
			return errUnverified
		}
		return nil
	}
	return false, verify, nil
}

func (p ActionPlan) observe(ctx context.Context, read ReadCommand) (action.State, error) {
	if err := p.verifyController(ctx, read); err != nil {
		return action.State{}, err
	}
	body, err := read(ctx, p.Readback)
	if err != nil {
		return action.State{}, fmt.Errorf("wireless: read static blacklist: %w", err)
	}
	// Observe identifies listed MACs. Require a recognized complete table before
	// interpreting a missing MAC as absence. Unrecognized device replies fail closed.
	header := false
	var table strings.Builder
	for line := range strings.Lines(body) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		normalized := strings.Join(fields, " ")
		if !header {
			if !strings.EqualFold(normalized, "MAC address Duration") {
				return action.State{}, errUnverified
			}
			header = true
		} else if strings.Trim(normalized, "- ") != "" {
			if len(fields) < 2 {
				return action.State{}, errUnverified
			}
			if _, err := sdk.ParseMAC(fields[0]); err != nil {
				return action.State{}, errUnverified
			}
		}
		table.WriteString(normalized)
		table.WriteByte('\n')
	}
	if !header {
		return action.State{}, errUnverified
	}
	state, err := h3c.New(h3c.Options{}).Observe(p.Kind, p.change.MAC, table.String())
	if err != nil {
		return action.State{}, fmt.Errorf("wireless: decode static blacklist: %w", err)
	}
	return state, nil
}

package wireless

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/gatework/net-connector/driver"
	"github.com/gatework/net-connector/profiles"
	"github.com/gatework/net-connector/terminal"
	"github.com/gatework/net-connector/vendors/h3c"
	"github.com/gatework/netops/v2/budget"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/neighbor"
	sdk "github.com/gatework/wireless"
	wh3c "github.com/gatework/wireless/vendors/h3c"

	"github.com/gatework/motor/internal/netops/access"
)

// CollectionSession is the read-only surface the collection uses.
type CollectionSession interface {
	Collect(ctx context.Context, commands []string, b *budget.Budget) (capture.Capture, error)
	Prompt() string
	Close() error
}

// Dialer opens a session for a resolved controller. The caller owns closing it.
type Dialer func(ctx context.Context, target access.Target) (CollectionSession, error)

// ConnectorDialer opens real controller sessions through net-connector.
func ConnectorDialer() Dialer {
	return func(ctx context.Context, target access.Target) (CollectionSession, error) {
		return access.Open(ctx, target)
	}
}

type apReader struct {
	target   access.Target
	prompt   string
	username string
	password string
}

// read uses an isolated controller session for a single AP. The selected AP
// address comes from the controller and the probe comes from netops.
func (a apReader) read(ctx context.Context, ap sdk.AccessPoint) (rows []Neighbor, err error) {
	probe, ok := profiles.Neighbor(a.target.Profile)
	if !ok || a.target.Profile != wh3c.Platform || probe.Protocol != neighbor.LLDP {
		return nil, failure.New(failure.CodeUnsupported, "wireless: AP neighbor probe")
	}
	if a.username == "" || a.password == "" || strings.ContainsAny(a.username+a.password, "\r\n\x00") {
		return nil, failure.New(failure.CodeNoCreds, "wireless: AP credentials")
	}
	if !ap.IP.Is4() || !ap.IP.IsGlobalUnicast() || !ap.Running() {
		return nil, failure.New(failure.CodeUnreachable, "wireless: AP unavailable")
	}

	// Recognize both endpoints and verify the prompt on every transition.
	g := h3c.Grammar()
	if ap.Name == "" || strings.ContainsAny(ap.Name, "<> \t\r\n") {
		return nil, failure.New(failure.CodeInvalid, "wireless: missing or invalid AP name")
	}
	// Learn the controller hostname for connector's identity gate. Allow
	// only the selected AP prompt during the nested dialogue.
	g.Prompts = []terminal.Prompt{{Mode: terminal.ModePrivileged, Expr: "<(?:" + terminal.Host + "|" + regexp.QuoteMeta(ap.Name) + ")>"}}
	drv, err := driver.BuildBase(a.target.Profile, g)
	if err != nil {
		return nil, failure.Wrap(failure.CodeInvalid, "wireless: AP grammar", err)
	}
	s, err := access.OpenWithDriver(ctx, a.target, drv)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	if a.prompt == "" || s.Prompt() != a.prompt {
		return nil, failure.New(failure.CodeProtocol, "wireless: controller prompt mismatch")
	}
	login, err := s.Run(ctx, terminal.Command{
		Text: "telnet " + ap.IP.String(), Sensitive: true, Timeout: 10 * time.Second,
		Rules: []terminal.Rule{
			{Name: "ap_username", Pattern: `(?i)(?:login|username):`, Reply: terminal.Answer(a.username)},
			{Name: "ap_password", Pattern: `(?i)password:`, Reply: terminal.Answer(a.password)},
		},
	})
	// Sensitive responses intentionally omit prompts. Use session state.
	apPrompt := s.Prompt()
	if err != nil || !login.OK() || apPrompt != "<"+ap.Name+">" || apPrompt == a.prompt {
		return nil, failure.Wrap(failure.CodeUnconfirmed, "wireless: AP login", err)
	}
	return readAPProbe(ctx, s, g.Preparation, probe, apPrompt, a.prompt)
}

func readAPProbe(ctx context.Context, s *access.Session, preparation []string, probe neighbor.Probe, apPrompt, controllerPrompt string) ([]Neighbor, error) {
	for _, cmd := range preparation {
		if _, err := runAPCommand(ctx, s, cmd, apPrompt); err != nil {
			return nil, err
		}
	}
	body, err := runAPCommand(ctx, s, probe.Command, apPrompt)
	if err != nil {
		return nil, err
	}
	if s.Prompt() != apPrompt || ctx.Err() != nil {
		return nil, failure.Wrap(failure.CodeUnconfirmed, "wireless: AP prompt", ctx.Err())
	}
	exit, err := s.Run(ctx, terminal.Command{Text: "quit", Sensitive: true})
	if err != nil || !exit.OK() || s.Prompt() != controllerPrompt {
		return nil, failure.Wrap(failure.CodeUnconfirmed, "wireless: AP exit", err)
	}
	parsed, err := probe.Parse(body)
	if err != nil {
		return nil, failure.Wrap(failure.CodeIncomplete, "wireless: AP neighbor evidence", err)
	}
	rows := make([]Neighbor, 0, len(parsed))
	for _, n := range parsed {
		rows = append(rows, Neighbor{LocalInterface: n.LocalPort, RemoteChassisID: n.ChassisID, RemoteName: n.System, RemoteInterface: n.Port})
	}
	return rows, nil
}

func runAPCommand(ctx context.Context, s *access.Session, command, prompt string) (string, error) {
	r, err := s.Run(ctx, terminal.Command{Text: command})
	switch {
	case err != nil:
		return "", err
	case r.Prompt != prompt:
		return "", failure.New(failure.CodeProtocol, "wireless: AP prompt mismatch")
	case !r.OK():
		return "", failure.New(failure.CodeRejected, "wireless: AP command")
	}
	return r.Text(), nil
}

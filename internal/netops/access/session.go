package access

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gatework/expect/record"
	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/driver"
	"github.com/gatework/net-connector/terminal"
	"github.com/gatework/net-connector/transport"
	"github.com/gatework/net-connector/transport/ssh"
	"github.com/gatework/net-connector/transport/telnet"
	"github.com/gatework/net-connector/vendors"
	"github.com/gatework/netops/credential"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/secret"
)

// ConnectionConfig contains the resolved transport and terminal limits.
type ConnectionConfig struct {
	Credentials                  Credentials
	Protocol                     string
	Port                         int
	HostKeyPolicy                ssh.Policy
	KnownHosts                   string
	LoginTimeout, CommandTimeout time.Duration
	MaxOutputBytes               int
}

// Session owns one logged-in connector session and its write counter.
type Session struct {
	*connector.Session
	counter *writeProgress
}

// Open connects a session to target. The caller closes it.
func Open(ctx context.Context, t Target) (*Session, error) {
	return openTarget(ctx, t, vendors.Builtin())
}

// OpenWithDriver opens an isolated session with a task-specific terminal grammar.
func OpenWithDriver(ctx context.Context, t Target, drv driver.Driver) (*Session, error) {
	if drv.Platform() != t.Profile {
		return nil, ErrUnknownProfile
	}
	reg, err := driver.NewRegistry(drv)
	if err != nil {
		return nil, err
	}
	return openTarget(ctx, t, reg)
}

func openTarget(ctx context.Context, t Target, registry *driver.Registry) (*Session, error) {
	var tr transport.Dialer
	switch t.Config.Protocol {
	case "telnet":
		tr = telnet.New(telnet.Options{Timeout: t.Config.LoginTimeout})
	case "ssh":
		d, err := ssh.New(ssh.Options{HostKeys: t.Config.HostKeyPolicy, KnownHosts: t.Config.KnownHosts, Timeout: t.Config.LoginTimeout})
		if err != nil {
			return nil, err
		}
		tr = d
	default:
		return nil, fmt.Errorf("access: unknown protocol %q", t.Config.Protocol)
	}
	return open(ctx, t, tr, registry)
}

func open(ctx context.Context, t Target, tr transport.Dialer, registry *driver.Registry) (*Session, error) {
	addr, err := netip.ParseAddr(t.Device.IP)
	if err != nil {
		return nil, err
	}
	cred := t.Config.Credentials
	var written writeProgress
	d, err := connector.NewDialer(connector.Options{Registry: registry,
		Credentials: credential.Static{Username: cred.Username, Password: secret.New(cred.Password), EnablePassword: secret.New(cred.EnablePassword)},
		Transport:   countingDialer{tr, &written}, Port: t.Config.Port, Timeout: t.Config.CommandTimeout, MaxOutput: t.Config.MaxOutputBytes,
		// Motor keeps bounded task receipts. Raw terminal transcripts can contain secrets.
		Recorder: record.Disabled(),
	})
	if err != nil {
		return nil, err
	}
	if t.Config.LoginTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t.Config.LoginTimeout)
		defer cancel()
	}
	s, err := d.Dial(ctx, device.Device{Mgmt: addr, Name: t.Device.Name, Platform: t.Profile})
	if err != nil {
		return nil, err
	}
	return &Session{s, &written}, nil
}

type writeProgress struct {
	bytes  atomic.Int64
	errors atomic.Int64
}

type countingDialer struct {
	transport.Dialer
	count *writeProgress
}

func (d countingDialer) Dial(ctx context.Context, t transport.Target, a transport.Auth, w transport.Window) (io.ReadWriteCloser, error) {
	s, err := d.Dialer.Dial(ctx, t, a, w)
	if err != nil {
		return nil, err
	}
	return countingStream{s, d.count}, nil
}

type countingStream struct {
	io.ReadWriteCloser
	count *writeProgress
}

func (s countingStream) Write(b []byte) (int, error) {
	n, err := s.ReadWriteCloser.Write(b)
	s.count.bytes.Add(int64(n))
	if err != nil {
		s.count.errors.Add(1)
	}
	return n, err
}

// Script is an ordered set of validated, single-line device commands.
type Script []terminal.Command

// ParseScript skips comments and empty lines and validates every command before use.
func ParseScript(body string) (Script, error) {
	var script Script
	for line := range strings.SplitSeq(body, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimLeft(line, " \t"), "#") {
			continue
		}
		cmd := terminal.Command{Text: line}
		if err := cmd.Validate(); err != nil {
			return nil, err
		}
		script = append(script, cmd)
	}
	return script, nil
}

// Attempt retains the number of bytes the stream accepted even on a lost reply.
type Attempt struct {
	Command, Output  string
	Written          int
	WriteUnconfirmed bool
	Complete         bool
}

// Result retains the receipts of attempted commands and counts accepted commands.
type Result struct {
	Attempts []Attempt
	Accepted int
}

// MayHaveWritten reports whether any attempt wrote bytes or had an unconfirmed write.
func (r Result) MayHaveWritten() bool {
	for _, a := range r.Attempts {
		if a.Written > 0 || a.WriteUnconfirmed {
			return true
		}
	}
	return false
}

// WriteFailureCode returns the code persisted when script execution fails.
func WriteFailureCode(err error) string {
	if e, ok := errors.AsType[*failure.Error](err); ok && e.Code != "" {
		return string(e.Code)
	}
	if errors.Is(err, context.Canceled) {
		return string(failure.CodeCancelled)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return string(failure.CodeTimeout)
	}
	return "execution_failed"
}

// ExecuteScript sends commands sequentially on this exclusive session.
func (s *Session) ExecuteScript(ctx context.Context, script Script) (Result, error) {
	var res Result
	if !s.State().Writable {
		return res, failure.New(failure.CodeUnsupported, "access: device refuses writes")
	}
	for _, cmd := range script {
		if err := cmd.Validate(); err != nil {
			return res, err
		}
	}
	for _, cmd := range script {
		before := s.counter.bytes.Load()
		errorsBefore := s.counter.errors.Load()
		resp, err := s.Run(ctx, cmd)
		text, out := cmd.Text, resp.Raw
		if cmd.Sensitive {
			text = "[redacted]"
			out = "[redacted]"
		}
		res.Attempts = append(res.Attempts, Attempt{Command: text, Output: out, Written: int(s.counter.bytes.Load() - before), WriteUnconfirmed: s.counter.errors.Load() != errorsBefore, Complete: err == nil && resp.Prompt != ""})
		if err != nil {
			return res, err
		}
		if !resp.OK() {
			return res, failure.New(failure.CodeRejected, "access: command rejected").Because(string(resp.Reason()))
		}
		if resp.Prompt == "" {
			return res, failure.New(failure.CodeIncomplete, "access: missing prompt")
		}
		res.Accepted++
	}
	return res, nil
}

// ReadResponse returns the accepted exchange with its observed closing prompt.
func (s *Session) ReadResponse(ctx context.Context, cmd string) (terminal.Response, error) {
	r, err := s.Run(ctx, terminal.Command{Text: cmd})
	if err != nil {
		return terminal.Response{}, err
	}
	if !r.OK() || r.Prompt == "" {
		return terminal.Response{}, failure.New(failure.CodeIncomplete, "access: readback incomplete")
	}
	return r, nil
}

// CommitScript runs a candidate transaction through the platform's commit procedure.
func (s *Session) CommitScript(ctx context.Context, script Script) (Result, error) {
	body := make([]string, len(script))
	for i, cmd := range script {
		body[i] = cmd.Text
	}
	before := s.counter.bytes.Load()
	rec, err := s.Commit(ctx, body, driver.CommitOptions{})
	result := Result{}
	for _, resp := range rec.Responses {
		result.Attempts = append(result.Attempts, Attempt{Command: resp.Command, Output: resp.Raw, Complete: resp.OK() && resp.Prompt != ""})
	}
	// The procedure can have sent candidate lines before losing its response.
	result.Attempts = append(result.Attempts, Attempt{Command: "commit", Written: int(s.counter.bytes.Load() - before), WriteUnconfirmed: err != nil, Complete: err == nil})
	if err == nil {
		result.Accepted = len(script)
	}
	return result, err
}

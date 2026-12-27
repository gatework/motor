package access

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/net-connector/connectortest"
	"github.com/gatework/net-connector/vendors"
	"github.com/gatework/netops/v2/failure"
)

func TestScriptLostReplyRetainsTransportWrite(t *testing.T) {
	t.Parallel()
	tg := Target{Device: device.Device{IP: "192.0.2.1", Name: "sw"}, Profile: "h3c", Config: ConnectionConfig{Credentials: Credentials{Username: "ops", Password: "secret"}, CommandTimeout: time.Second}}
	tr := connectortest.NewDialer(t, []connectortest.Step{
		connectortest.Send("\r\n<sw>"), connectortest.Reply("screen-length disable\n", "screen-length disable\r\n<sw>"),
		connectortest.Reply("system-view\n", "system-view\r\n[sw]"), connectortest.Hangup("vlan 10\n"),
	})
	s, err := open(t.Context(), tg, tr, vendors.Builtin())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	script, err := ParseScript("# VLAN setup\r\nsystem-view\r\nvlan 10\nreturn")
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.ExecuteScript(t.Context(), script)
	if err == nil || res.Accepted != 1 || len(res.Attempts) != 2 || !res.Attempts[0].Complete || res.Attempts[1].Complete || res.Attempts[1].Written != len("vlan 10\n") {
		t.Fatalf("accepted=%d attempts=%+v err=%v", res.Accepted, res.Attempts, err)
	}
}

func TestResult_MayHaveWritten(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		attempt Attempt
		want    bool
	}{
		{"no bytes", Attempt{}, false},
		{"bytes written", Attempt{Written: 1}, true},
		{"unconfirmed write", Attempt{WriteUnconfirmed: true}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			result := Result{Attempts: []Attempt{{}, tt.attempt}}
			if got := result.MayHaveWritten(); got != tt.want {
				t.Fatalf("MayHaveWritten() = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestWriteFailureCode(t *testing.T) {
	t.Parallel()
	rejected := failure.New(failure.CodeRejected, "script command")
	tests := []struct {
		err  error
		want string
	}{
		{errors.Join(context.Canceled, rejected), "rejected"},
		{errors.Join(context.DeadlineExceeded, context.Canceled), "cancelled"},
		{context.DeadlineExceeded, "timeout"},
		{errors.New("unknown script failure"), "execution_failed"},
	}
	for _, tt := range tests {
		if got := WriteFailureCode(tt.err); got != tt.want {
			t.Errorf("WriteFailureCode(%v) = %q, want %q", tt.err, got, tt.want)
		}
	}
}

func TestRawScriptCannotChangeSharedCandidate(t *testing.T) {
	t.Parallel()
	const op = "\r\nadmin@fw(active)> "
	tg := Target{Device: device.Device{IP: "192.0.2.1", Name: "sw"}, Profile: "palo_alto", Config: ConnectionConfig{Credentials: Credentials{Username: "admin", Password: "fixture"}, CommandTimeout: time.Second}}
	tr := connectortest.NewDialer(t, []connectortest.Step{
		connectortest.Send(op), connectortest.Reply("set cli pager off\n", op),
		connectortest.Hangup("exit\n"),
	})
	s, err := open(t.Context(), tg, tr, vendors.Builtin())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	result, err := s.ExecuteScript(t.Context(), Script{{Text: "show system info"}, {Text: "set deviceconfig system hostname fw"}})
	if failure.Reason(err) != "candidate_control" || result.Accepted != 0 || len(result.Attempts) != 0 || result.MayHaveWritten() {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

package access

import (
	"testing"
	"time"

	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/net-connector/connectortest"
	"github.com/gatework/net-connector/vendors"
)

func TestScriptLostReplyRetainsTransportWrite(t *testing.T) {
	t.Parallel()
	tg := Target{Device: device.Device{IP: "192.0.2.1"}, Profile: "h3c", Config: ConnectionConfig{Credentials: Credentials{Username: "ops", Password: "secret"}, CommandTimeout: time.Second}}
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

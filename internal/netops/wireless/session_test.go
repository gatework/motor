package wireless

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"net/netip"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/net-connector/profiles"
	sdk "github.com/gatework/wireless"
	"github.com/gatework/wireless/vendors/h3c"
)

// TestAPDialogue exercises the real Telnet transport, controller/AP login,
// exact prompt checks, LLDP receipt and return to the original controller.
func TestAPDialogue(t *testing.T) {
	t.Parallel()
	probe, ok := profiles.Neighbor(h3c.Platform)
	if !ok {
		t.Fatal("H3C AP neighbor probe is missing")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		reader := bufio.NewReader(conn)
		fmt.Fprint(conn, "\r\n<WLC>")
		for n, step := range []struct{ want, reply string }{
			{"screen-length disable", "<WLC>"}, {"telnet 192.0.2.25", "Username:"}, {"tester", "Password:"}, {"ap-secret", "<AP25>"},
			{"screen-length disable", "<AP25>"},
			{probe.Command, "LocalIf  Chassis ID      Port ID  System Name\r\nGE1/0/1  0011-2233-4455  GE1/0/2  SW1\r\n<AP25>"}, {"quit", "<WLC>"},
		} {
			line, e := reader.ReadString('\n')
			if e != nil {
				done <- fmt.Errorf("read dialogue step %d: %w", n+1, e)
				return
			}
			if strings.TrimSpace(line) != step.want {
				done <- fmt.Errorf("unexpected dialogue at step %d", n+1)
				return
			}
			if _, e = fmt.Fprint(conn, "\r\n"+step.reply); e != nil {
				done <- e
				return
			}
		}
		done <- nil
	}()
	a := apReader{
		target: access.Target{Profile: h3c.Platform, Device: device.Device{IP: "127.0.0.1", Name: "WLC"}, Config: access.ConnectionConfig{
			Protocol: "telnet", Port: ln.Addr().(*net.TCPAddr).Port, CommandTimeout: time.Second,
			Credentials: access.Credentials{Username: "ops", Password: "controller-secret"},
		}},
		prompt: "<WLC>", username: "tester", password: "ap-secret",
	}
	out, err := a.read(t.Context(), sdk.AccessPoint{Name: "AP25", IP: netip.MustParseAddr("192.0.2.25"), State: sdk.APRun})
	if e := <-done; e != nil {
		t.Fatal(e, err)
	}
	if err != nil || len(out) != 1 || out[0].RemoteName != "SW1" || out[0].LocalInterface != "GE1/0/1" || out[0].RemoteInterface != "GE1/0/2" {
		t.Fatalf("AP query: err=%v outcome=%#v", err, out)
	}
}

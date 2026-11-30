package diagnostic

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/motor/internal/platform/apperr"
)

// Bounds on probes.
const (
	clientTimeout = 60 * time.Second
	serverTimeout = 120 * time.Second
	maxOutput     = 256 << 10
)

// Tools a run may use.
var Tools = []string{"ping", "mtr", "traceroute", "nexttrace", "iperf3"}

// ErrInvalid reports a request the probes refuse.
var ErrInvalid = apperr.New(apperr.KindInvalid, "diagnostic.invalid_request", "诊断参数不正确")

var hostnameLabel = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// Request asks for one probe.
type Request struct {
	Tool     string `json:"tool" binding:"required,oneof=ping mtr traceroute nexttrace iperf3"`
	Target   string `json:"target" binding:"max=253"`
	Family   string `json:"family" binding:"omitempty,oneof=auto 4 6"`
	Mode     string `json:"mode" binding:"omitempty,oneof=client server"`
	Port     int    `json:"port" binding:"min=0,max=65535"`
	Duration int    `json:"duration" binding:"min=0,max=30"`
	Reverse  bool   `json:"reverse"`
}

// command is a validated probe ready to execute. Arguments never pass
// through a shell, and the target can never start with "-".
type command struct {
	tool    string
	args    []string
	target  string
	family  string
	mode    string
	port    int
	timeout time.Duration
}

func (c command) String() string {
	return c.tool + " " + strings.Join(c.args, " ")
}

// build validates r. serverPort is the port a server-mode iperf3 listens
// on; the caller allocates it.
func build(r Request, serverPort int) (command, error) {
	r.Target = strings.TrimSpace(r.Target)
	if r.Family == "" {
		r.Family = "auto"
	}
	if r.Mode == "" {
		r.Mode = "client"
	}
	if r.Mode == "server" && r.Tool != "iperf3" {
		return command{}, ErrInvalid.WithMessage("只有 iperf3 支持服务端模式")
	}
	c := command{tool: r.Tool, target: r.Target, family: r.Family, mode: r.Mode, timeout: clientTimeout}
	var family []string
	if r.Family != "auto" {
		family = []string{"-" + r.Family}
	}
	args := func(rest ...string) []string { return append(slices.Clone(family), rest...) }
	if r.Mode == "server" {
		c.target, c.port, c.timeout = "", serverPort, serverTimeout
		c.args = args("-s", "-1", "-p", strconv.Itoa(serverPort), "--forceflush")
		return c, nil
	}
	if !validTarget(r.Target, r.Family) {
		return command{}, ErrInvalid.WithMessage("目标必须是有效的主机名或单播 IP 地址")
	}
	switch r.Tool {
	case "ping":
		c.args = args("-n", "-c", "5", "-W", "2", r.Target)
	case "mtr":
		c.args = args("--report", "--report-wide", "--no-dns", "--report-cycles", "10",
			"--interval", "0.5", "--max-ttl", "20", r.Target)
	case "traceroute":
		c.args = args("-n", "-m", "20", "-q", "1", "-w", "1", r.Target)
	case "nexttrace":
		c.args = args("--no-color", "--no-rdns", "--max-hops", "20", "--queries", "1",
			"--timeout", "1000", "--data-provider", "disable-geoip", r.Target)
	case "iperf3":
		c.port = cmpOr(r.Port, 5201)
		duration := cmpOr(r.Duration, 10)
		c.args = args("-c", r.Target, "-p", strconv.Itoa(c.port), "-t", strconv.Itoa(duration),
			"-i", "1", "--connect-timeout", "5000", "--forceflush")
		if r.Reverse {
			c.args = append(c.args, "-R")
		}
	default:
		return command{}, ErrInvalid
	}
	return c, nil
}

func validTarget(target, family string) bool {
	if addr, err := netip.ParseAddr(target); err == nil {
		if addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() {
			return false
		}
		return family == "auto" || (family == "4") == addr.Is4()
	}
	if target == "" || len(target) > 253 {
		return false
	}
	labels := strings.Split(strings.TrimSuffix(target, "."), ".")
	for _, l := range labels {
		if !hostnameLabel.MatchString(l) {
			return false
		}
	}
	// A name of only digits would be an IPv4 address the parser rejected.
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

func cmpOr(v, fallback int) int {
	if v == 0 {
		return fallback
	}
	return v
}

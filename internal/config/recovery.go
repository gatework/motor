package config

import (
	"errors"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Recovery configures the console origin and the SMTP relay used for password recovery.
type Recovery struct {
	PublicOrigin string `mapstructure:"public_origin"`
	SMTPAddress  string `mapstructure:"smtp_address"`
	SMTPFrom     string `mapstructure:"smtp_from"`
	SMTPUsername string `mapstructure:"smtp_username"`
	SMTPPassword string `mapstructure:"-"`
	SMTPMode     string `mapstructure:"smtp_mode"`
}

func (r Recovery) validate() error {
	if r.SMTPAddress == "" && r.PublicOrigin == "" && r.SMTPFrom == "" && r.SMTPUsername == "" && r.SMTPPassword == "" {
		return nil
	}
	u, err := url.Parse(r.PublicOrigin)
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("config: recovery.public_origin must be the console origin")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname())) {
		return errors.New("config: recovery.public_origin requires HTTPS, except on a loopback address")
	}
	host, port, err := net.SplitHostPort(r.SMTPAddress)
	if err != nil || host == "" {
		return errors.New("config: recovery.smtp_address must be a host and port")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return errors.New("config: recovery.smtp_address has an invalid port")
	}
	from, err := mail.ParseAddress(r.SMTPFrom)
	if err != nil || from.Address != r.SMTPFrom || strings.ContainsAny(r.SMTPFrom, "\r\n") {
		return errors.New("config: recovery.smtp_from must be an email address")
	}
	switch r.SMTPMode {
	case "starttls", "tls":
	case "loopback":
		if !isLoopback(host) || r.SMTPUsername != "" || r.SMTPPassword != "" {
			return errors.New("config: loopback SMTP requires an unauthenticated loopback relay")
		}
	default:
		return errors.New("config: recovery.smtp_mode must be starttls, tls or loopback")
	}
	if (r.SMTPUsername == "") != (r.SMTPPassword == "") {
		return errors.New("config: set both recovery.smtp_username and MOTOR_RECOVERY_SMTP_PASSWORD for SMTP authentication")
	}
	return nil
}

func isLoopback(host string) bool {
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

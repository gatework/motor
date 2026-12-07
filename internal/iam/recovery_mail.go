package iam

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"

	"github.com/gatework/motor/internal/config"
)

// SMTPMailer delivers recovery messages through a configured relay.
type SMTPMailer struct{ Config config.Recovery }

// Send delivers a single link to its registered mailbox.
func (m SMTPMailer) Send(ctx context.Context, recipient, link string) error {
	to, err := mail.ParseAddress(recipient)
	if err != nil || to.Address != recipient || strings.ContainsAny(recipient, "\r\n") {
		return errors.New("iam: invalid recovery recipient")
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	host, _, err := net.SplitHostPort(m.Config.SMTPAddress)
	if err != nil {
		return errors.New("iam: invalid recovery relay")
	}
	tlsConfig := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	var conn net.Conn
	if m.Config.SMTPMode == "tls" {
		conn, err = (&tls.Dialer{NetDialer: dialer, Config: tlsConfig}).DialContext(ctx, "tcp", m.Config.SMTPAddress)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", m.Config.SMTPAddress)
	}
	if err != nil {
		return errors.New("iam: could not connect to recovery relay")
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		return errors.New("iam: could not set recovery relay deadline")
	}
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return errors.New("iam: recovery relay greeting failed")
	}
	if m.Config.SMTPMode == "starttls" {
		if err := client.StartTLS(tlsConfig); err != nil {
			return errors.New("iam: recovery relay TLS failed")
		}
	}
	if m.Config.SMTPUsername != "" {
		if err := client.Auth(smtp.PlainAuth("", m.Config.SMTPUsername, m.Config.SMTPPassword, host)); err != nil {
			return errors.New("iam: recovery relay authentication failed")
		}
	}
	if err := client.Mail(m.Config.SMTPFrom); err != nil {
		return errors.New("iam: recovery relay rejected sender")
	}
	if err := client.Rcpt(recipient); err != nil {
		return errors.New("iam: recovery relay rejected recipient")
	}
	w, err := client.Data()
	if err != nil {
		return errors.New("iam: recovery relay rejected message")
	}
	body := "请打开以下链接重置 Motor 账户密码。链接自申请起 15 分钟内有效，仅可使用一次。\r\n\r\n" + link + "\r\n\r\n如未申请找回密码，请忽略此邮件。\r\n"
	encoded := base64.StdEncoding.EncodeToString([]byte(body))
	if _, err := fmt.Fprintf(w, "From: %s\r\nTo: %s\r\nSubject: Motor password recovery\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n", m.Config.SMTPFrom, recipient, time.Now().Format(time.RFC1123Z)); err != nil {
		return errors.New("iam: recovery message write failed")
	}
	for len(encoded) > 0 {
		n := min(76, len(encoded))
		if _, err := fmt.Fprintf(w, "%s\r\n", encoded[:n]); err != nil {
			return errors.New("iam: recovery message write failed")
		}
		encoded = encoded[n:]
	}
	if err := w.Close(); err != nil {
		return errors.New("iam: recovery relay did not accept message")
	}
	_ = client.Quit()
	return nil
}

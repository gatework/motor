package iam_test

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/gatework/motor/internal/config"
	"github.com/gatework/motor/internal/iam"
)

func TestRecoveryMail_UsesConfiguredTransport(t *testing.T) {
	for _, mode := range []string{"loopback", "starttls"} {
		t.Run(mode, func(t *testing.T) {
			var lc net.ListenConfig
			ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ln.Close() })
			type delivery struct {
				msg string
				err error
			}
			result := make(chan delivery, 1)
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					result <- delivery{err: err}
					return
				}
				defer func() { _ = conn.Close() }()
				if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					result <- delivery{err: err}
					return
				}
				msg, err := receiveSMTP(conn)
				result <- delivery{msg: msg, err: err}
			}()
			mailer := iam.SMTPMailer{Config: config.Recovery{SMTPAddress: ln.Addr().String(), SMTPFrom: "motor@example.org", SMTPMode: mode}}
			link := "https://motor.example/user/reset-password#token=opaque"
			err = mailer.Send(t.Context(), "operator@example.org", link)
			got := <-result
			if got.err != nil {
				t.Fatal(got.err)
			}
			if mode == "starttls" {
				if err == nil || got.msg != "" {
					t.Fatal("STARTTLS failure delivered mail")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			msg, err := mail.ReadMessage(strings.NewReader(got.msg))
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, msg.Body))
			if err != nil {
				t.Fatal(err)
			}
			if msg.Header.Get("To") != "operator@example.org" || !strings.Contains(string(body), link) {
				t.Fatal("message recipient or recovery link missing")
			}
		})
	}
}

func receiveSMTP(conn net.Conn) (string, error) {
	r := textproto.NewReader(bufio.NewReader(conn))
	if _, err := fmt.Fprint(conn, "220 test relay\r\n"); err != nil {
		return "", err
	}
	var msg string
	for {
		line, err := r.ReadLine()
		if errors.Is(err, io.EOF) {
			return msg, nil
		}
		if err != nil {
			return "", err
		}
		cmd, _, _ := strings.Cut(line, " ")
		reply := "250 OK\r\n"
		switch cmd {
		case "STARTTLS":
			reply = "454 TLS unavailable\r\n"
		case "DATA":
			if _, err := fmt.Fprint(conn, "354 send message\r\n"); err != nil {
				return "", err
			}
			body, err := r.ReadDotBytes()
			if err != nil {
				return "", err
			}
			msg = string(body)
		case "QUIT":
			_, err := fmt.Fprint(conn, "221 bye\r\n")
			return msg, err
		}
		if _, err := fmt.Fprint(conn, reply); err != nil {
			return "", err
		}
	}
}

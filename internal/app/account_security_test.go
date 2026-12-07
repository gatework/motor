package app_test

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/gatework/motor/internal/config"
)

func TestHTTP_AuditPruneNeedsAdministrator(t *testing.T) {
	h, _ := newApp(t)
	admin := &client{t: t, h: h}
	admin.login("admin", "123456")
	readAdmin := func(c *client) bool {
		return responseData[struct {
			IsAdministrator bool `json:"isAdministrator"`
		}](t, expectEndpoint(c, 200, http.MethodGet, "/api/v1/me", nil)).IsAdministrator
	}
	if !readAdmin(admin) {
		t.Fatal("built-in administrator was not identified")
	}
	role := responseData[struct{ ID int64 }](t, expectEndpoint(admin, 200, http.MethodPost, "/api/v1/roles", map[string]any{"key": "cleanup", "name": "cleanup", "status": "active", "permissions": []string{"system:audit:list", "system:audit:remove"}}))
	expectEndpoint(admin, 200, http.MethodPost, "/api/v1/users", map[string]any{"username": "auditor", "password": "password", "status": "active", "roleIds": []int64{role.ID}})
	auditor := &client{t: t, h: h}
	auditor.login("auditor", "password")
	if readAdmin(auditor) {
		t.Fatal("audit permissions granted administrator identity")
	}
	expectEndpoint(auditor, 200, http.MethodGet, "/api/v1/audit/logins", nil)
	path := "/api/v1/audit?before=2000-01-01T00:00:00Z"
	expectEndpoint(auditor, 403, http.MethodDelete, path, nil)
	expectEndpoint(admin, 200, http.MethodDelete, path, nil)
}

func TestHTTP_RecoveryAddressAndMFAChallenge(t *testing.T) {
	h, db := newApp(t, func(c *config.Config) { c.Auth.MFAKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)) })
	admin := &client{t: t, h: h}
	admin.login("admin", "123456")
	u := responseData[struct{ ID int64 }](t, expectEndpoint(admin, 200, http.MethodPost, "/api/v1/users", map[string]any{"username": "alice", "password": "initial-pass", "status": "active", "email": "one@example.org"}))
	alice := &client{t: t, h: h}
	alice.login("alice", "initial-pass")
	expectEndpoint(alice, 400, http.MethodPut, "/api/v1/me/profile", map[string]string{"email": "two@example.org"})
	expectEndpoint(alice, 200, http.MethodPut, "/api/v1/me/profile", map[string]string{"email": "two@example.org", "currentPassword": "initial-pass"})
	setup := responseData[struct{ Secret string }](t, expectEndpoint(alice, 200, http.MethodPost, "/api/v1/me/mfa/setup", map[string]string{"password": "initial-pass"}))
	code, err := totp.GenerateCode(setup.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	enabled := responseData[struct{ RecoveryCodes []string }](t, expectEndpoint(alice, 200, http.MethodPost, "/api/v1/me/mfa/enable", map[string]string{"code": code}))
	makeChallenge := func(password string) string {
		res := responseData[struct{ ChallengeToken string }](t, expectEndpoint(alice, 200, http.MethodPost, "/api/v1/session", map[string]string{"username": "alice", "password": password}))
		if res.ChallengeToken == "" {
			t.Fatal("lost MFA enrollment")
		}
		return res.ChallengeToken
	}
	old := makeChallenge("initial-pass")
	expectEndpoint(admin, 200, http.MethodPut, fmt.Sprintf("/api/v1/users/%d/password", u.ID), map[string]string{"password": "new-password"})
	expectEndpoint(alice, 401, http.MethodGet, "/api/v1/me", nil)
	expectEndpoint(alice, 401, http.MethodPost, "/api/v1/session/mfa", map[string]string{"challengeToken": old, "recoveryCode": enabled.RecoveryCodes[0]})
	expectEndpoint(alice, 200, http.MethodPost, "/api/v1/session/mfa", map[string]string{"challengeToken": makeChallenge("new-password"), "recoveryCode": enabled.RecoveryCodes[0]})
	challenge := makeChallenge("new-password")
	codes := make(chan int, 2)
	for _, recovery := range enabled.RecoveryCodes[1:3] {
		go func() {
			status, _ := admin.do(http.MethodPost, "/api/v1/session/mfa", map[string]string{"challengeToken": challenge, "recoveryCode": recovery})
			codes <- status
		}()
	}
	x, y := <-codes, <-codes
	if !((x == 200 && y == 401) || (x == 401 && y == 200)) {
		t.Fatalf("parallel MFA statuses %d %d", x, y)
	}
	var left, logins int64
	if err := db.Table("user_recovery_codes").Where("user_id=? AND used_at IS NULL", u.ID).Count(&left).Error; err != nil || left != int64(len(enabled.RecoveryCodes)-2) {
		t.Fatalf("remaining recovery codes %d: %v", left, err)
	}
	if err := db.Table("login_logs").Where("user_id=? AND reason=? AND success", u.ID, "mfa_verified").Count(&logins).Error; err != nil || logins != 2 {
		t.Fatalf("verified MFA logins %d: %v", logins, err)
	}

}

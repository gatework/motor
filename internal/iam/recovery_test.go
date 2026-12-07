package iam_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"github.com/redis/go-redis/v9"
	"golang.org/x/crypto/bcrypt"

	"github.com/gatework/motor/internal/iam"
	"github.com/gatework/motor/internal/platform/database/dbtest"
)

type mailCapture struct{ address, link string }

func (m *mailCapture) Send(_ context.Context, address, link string) error {
	m.address = address
	m.link = link
	return nil
}

func TestPasswordRecovery(t *testing.T) {
	db := dbtest.New(t)
	addr := os.Getenv("MOTOR_TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("MOTOR_TEST_REDIS_ADDR is not set")
	}
	ctx := t.Context()
	rdb := redis.NewClient(&redis.Options{Addr: addr, DB: 13})
	t.Cleanup(func() { _ = rdb.Close() })
	queue := asynq.NewClientFromRedisClient(rdb)
	mail := &mailCapture{}
	svc := iam.NewRecovery(db, rdb, queue, mail, "https://motor.example", strings.Repeat("s", 32))
	ip := uuid.NewString()
	type holder struct {
		user  *iam.User
		grant iam.RecoveryRequest
		token string
	}
	makeGrant := func() holder {
		t.Helper()
		email := uuid.NewString() + "@example.org"
		u := &iam.User{Username: uuid.NewString(), Email: email, Status: iam.StatusActive, AuthVersion: 1, PasswordHash: "previous"}
		if err := db.Create(u).Error; err != nil {
			t.Fatal(err)
		}
		if err := svc.Request(ctx, strings.ToUpper(email), ip); err != nil {
			t.Fatal(err)
		}
		var grant iam.RecoveryRequest
		if err := db.Where("user_id=?", u.ID).Take(&grant).Error; err != nil {
			t.Fatal(err)
		}
		if err := svc.Deliver(ctx, grant.ID); err != nil {
			t.Fatal(err)
		}
		link, err := url.Parse(mail.link)
		if err != nil {
			t.Fatal(err)
		}
		raw := strings.TrimPrefix(link.Fragment, "token=")
		digest := sha256.Sum256([]byte(raw))
		if mail.address != email || link.Host != "motor.example" || link.RawQuery != "" || link.Path != "/user/reset-password" || raw == "" || !bytes.Equal(digest[:], grant.TokenDigest) {
			t.Fatal("mail link or stored digest did not match")
		}
		return holder{user: u, grant: grant, token: raw}
	}
	h := makeGrant()
	if err := svc.Validate(ctx, h.token, uuid.NewString()); err != nil {
		t.Fatalf("opening valid link: %v", err)
	}
	if err := svc.Request(ctx, h.user.Email, ip); err != nil {
		t.Fatal(err)
	}
	var count int64
	if err := db.Model(&iam.RecoveryRequest{}).Where("user_id=?", h.user.ID).Count(&count).Error; err != nil || count != 1 {
		t.Fatalf("cooldown: count %d err %v", count, err)
	}
	if err := svc.Reset(ctx, h.token, "123", ip); !errors.Is(err, iam.ErrWeakPassword) {
		t.Fatalf("weak password: %v", err)
	}
	out := make(chan error, 2)
	for range 2 {
		go func() { out <- svc.Reset(ctx, h.token, "replacement-password", ip) }()
	}
	a, b := <-out, <-out
	if !((a == nil && errors.Is(b, iam.ErrRecoveryLink)) || (b == nil && errors.Is(a, iam.ErrRecoveryLink))) {
		t.Fatalf("redemption results: %v, %v", a, b)
	}
	if err := svc.Validate(ctx, h.token, uuid.NewString()); !errors.Is(err, iam.ErrRecoveryLink) {
		t.Fatalf("reopening used link: %v", err)
	}
	var after iam.User
	if err := db.Take(&after, h.user.ID).Error; err != nil || after.AuthVersion != 2 || bcrypt.CompareHashAndPassword([]byte(after.PasswordHash), []byte("replacement-password")) != nil {
		t.Fatal("password or auth version did not rotate")
	}
	expired := makeGrant()
	if err := db.Model(&expired.grant).Update("expires_at", time.Now().Add(-time.Minute)).Error; err != nil {
		t.Fatal(err)
	}
	if err := svc.Reset(ctx, expired.token, "not-accepted", ip); !errors.Is(err, iam.ErrRecoveryLink) {
		t.Fatalf("expired link: %v", err)
	}
	changed := makeGrant()
	if err := db.Model(changed.user).Update("email", "changed@example.org").Error; err != nil {
		t.Fatal(err)
	}
	if err := svc.Reset(ctx, changed.token, "not-accepted", ip); !errors.Is(err, iam.ErrRecoveryLink) {
		t.Fatalf("changed mailbox: %v", err)
	}
	repeat := makeGrant()
	duplicate := iam.User{Username: uuid.NewString(), Email: repeat.user.Email, Status: iam.StatusActive, AuthVersion: 1}
	if err := db.Create(&duplicate).Error; err != nil {
		t.Fatal(err)
	}
	if err := svc.Reset(ctx, repeat.token, "not-accepted", ip); !errors.Is(err, iam.ErrRecoveryLink) {
		t.Fatalf("shared mailbox: %v", err)
	}
	if err := svc.Request(ctx, uuid.NewString()+"@example.org", ip); err != nil {
		t.Fatal(err)
	}
	var inert iam.RecoveryRequest
	if err := db.Where("user_id IS NULL").Take(&inert).Error; err != nil {
		t.Fatal(err)
	}
	mail.link = ""
	if err := svc.Deliver(ctx, inert.ID); err != nil || mail.link != "" {
		t.Fatalf("unknown recipient delivered: %v", err)
	}
}

package iam

import (
	"os"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func TestResetCannotRepopulateRevokedCachedVersion(t *testing.T) {
	addr := os.Getenv("MOTOR_TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("MOTOR_TEST_REDIS_ADDR is not set")
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr, DB: 13})
	t.Cleanup(func() { _ = rdb.Close() })
	c := NewAuthCache(rdb)
	id := time.Now().UnixNano()
	ctx := t.Context()
	if err := c.put(ctx, id, 1, true); err != nil {
		t.Fatal(err)
	}
	if err := c.revokeBefore(ctx, id, 2); err != nil {
		t.Fatal(err)
	}
	if err := c.put(ctx, id, 1, true); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := c.get(ctx, id); ok {
		t.Fatal("stale database read repopulated old credentials")
	}
	if err := c.put(ctx, id, 2, true); err != nil {
		t.Fatal(err)
	}
	if v, active, ok := c.get(ctx, id); !ok || v != 2 || !active {
		t.Fatal("new session version unavailable")
	}
}

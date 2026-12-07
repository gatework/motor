package iam

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

const authStateTTL = 5 * time.Minute

// AuthCache keeps each user's auth version and status in Redis so that
// authenticating a request does not hit PostgreSQL. Every write that
// changes either value invalidates the cached state. Password recovery also
// sets the minimum acceptable version to guard concurrent database reads.
type AuthCache struct {
	rdb redis.Cmdable
}

// NewAuthCache returns the cache shared by every service that changes a
// user's auth version or status.
func NewAuthCache(rdb redis.Cmdable) AuthCache {
	return AuthCache{rdb: rdb}
}

func (c AuthCache) get(ctx context.Context, userID int64) (version int64, active, ok bool) {
	vals, err := c.rdb.HMGet(ctx, authStateKey(userID), "version", "active").Result()
	if err != nil || len(vals) != 2 || vals[0] == nil || vals[1] == nil {
		return 0, false, false
	}
	v, err := strconv.ParseInt(fmt.Sprint(vals[0]), 10, 64)
	if err != nil {
		return 0, false, false
	}
	return v, fmt.Sprint(vals[1]) == "1", true
}

func (c AuthCache) put(ctx context.Context, userID, version int64, active bool) error {
	key := authStateKey(userID)
	flag := "0"
	if active {
		flag = "1"
	}
	if err := cacheAuthVersion.Run(ctx, c.rdb, []string{key}, version, flag, int64(authStateTTL/time.Second)).Err(); err != nil {
		return fmt.Errorf("iam: cache auth state: %w", err)
	}
	return nil
}

// A database read started before a password reset may finish after it. Keep
// the new version as a lower bound until a post-reset read fills the cache.
var cacheAuthVersion = redis.NewScript(`
local version = tonumber(redis.call('HGET', KEYS[1], 'version') or '0')
if version <= tonumber(ARGV[1]) then
  redis.call('HSET', KEYS[1], 'version', ARGV[1])
  if ARGV[2] == '' then redis.call('HDEL', KEYS[1], 'active') else redis.call('HSET', KEYS[1], 'active', ARGV[2]) end
  redis.call('EXPIRE', KEYS[1], ARGV[3])
end
return 1`)

func (c AuthCache) revokeBefore(ctx context.Context, id, version int64) error {
	if err := cacheAuthVersion.Run(ctx, c.rdb, []string{authStateKey(id)}, version, "", int64(authStateTTL/time.Second)).Err(); err != nil {
		return fmt.Errorf("iam: revoke previous auth state: %w", err)
	}
	return nil
}

func (c AuthCache) forget(ctx context.Context, userIDs ...int64) error {
	if len(userIDs) == 0 {
		return nil
	}
	keys := make([]string, 0, len(userIDs))
	for _, id := range userIDs {
		keys = append(keys, authStateKey(id))
	}
	if err := c.rdb.Del(ctx, keys...).Err(); err != nil {
		return fmt.Errorf("iam: drop auth state: %w", err)
	}
	return nil
}

func authStateKey(userID int64) string { return "iam:auth:" + strconv.FormatInt(userID, 10) }

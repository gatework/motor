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
// changes either value calls forget after its transaction commits.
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
	pipe := c.rdb.TxPipeline()
	pipe.HSet(ctx, key, "version", version, "active", flag)
	pipe.Expire(ctx, key, authStateTTL)
	if _, err := pipe.Exec(ctx); err != nil {
		return fmt.Errorf("iam: cache auth state: %w", err)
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

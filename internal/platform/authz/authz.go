// Package authz enforces permission keys with Casbin.
//
// A permission key has the form module:resource:action, for example
// network:circuit:edit. Routes declare the key they require; roles are
// granted keys; users are members of roles. The frontend receives the same
// keys, so the key a button checks is the key the backend enforces. The
// grant "*" allows everything, and "network:*" allows every network key.
//
// The policy lives in PostgreSQL. Every replica keeps an in-memory enforcer
// and reloads it when the shared policy version in Redis changes.
package authz

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/casbin/casbin/v3"
	"github.com/casbin/casbin/v3/model"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/httpx"
)

// All is the grant that allows every permission key.
const All = "*"

const versionKey = "authz:policy_version"

const casbinModel = `
[request_definition]
r = sub, obj

[policy_definition]
p = sub, obj

[role_definition]
g = _, _

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = g(r.sub, p.sub) && (p.obj == "*" || keyMatch(r.obj, p.obj))
`

// Permission is one node of the permission tree.
type Permission struct {
	Key    string
	Parent string
	Name   string
	Sort   int
}

// Grant gives a role one permission key.
type Grant struct {
	RoleID int64
	Key    string
}

// Membership puts a user in a role.
type Membership struct {
	UserID int64
	RoleID int64
}

// Policy is the complete authorization state.
type Policy struct {
	Grants      []Grant
	Memberships []Membership
}

// PolicySource loads the policy from storage.
type PolicySource interface {
	Policy(ctx context.Context) (Policy, error)
}

type snapshot struct {
	enforcer *casbin.Enforcer
	version  int64
}

// Guard authorizes requests against the current policy.
type Guard struct {
	source  PolicySource
	rdb     redis.Cmdable
	catalog map[string]Permission

	current atomic.Pointer[snapshot]
	mu      sync.Mutex // serialises reloads
}

// NewGuard loads the policy and returns a guard. catalog lists every key
// that routes may require.
func NewGuard(ctx context.Context, source PolicySource, rdb redis.Cmdable, catalog []Permission) (*Guard, error) {
	g := &Guard{source: source, rdb: rdb, catalog: make(map[string]Permission, len(catalog))}
	for _, p := range catalog {
		g.catalog[p.Key] = p
	}
	if _, err := g.refresh(ctx); err != nil {
		return nil, err
	}
	return g, nil
}

// Require returns middleware that allows the request only when the caller
// holds key. It panics when key is not in the catalogue: an undeclared key
// is a programming error that would otherwise lock everyone out silently.
func (g *Guard) Require(key string) gin.HandlerFunc {
	if _, ok := g.catalog[key]; !ok {
		panic("authz: route requires undeclared permission " + strconv.Quote(key))
	}
	return func(c *gin.Context) {
		p, ok := auth.Current(c)
		if !ok {
			httpx.Fail(c, apperr.ErrUnauthenticated)
			return
		}
		allowed, err := g.Allowed(c.Request.Context(), p.UserID, key)
		if err != nil {
			httpx.Fail(c, err)
			return
		}
		if !allowed {
			httpx.Fail(c, apperr.ErrForbidden)
			return
		}
		c.Next()
	}
}

// Allowed reports whether the user holds key.
func (g *Guard) Allowed(ctx context.Context, userID int64, key string) (bool, error) {
	s, err := g.fresh(ctx)
	if err != nil {
		return false, err
	}
	ok, err := s.enforcer.Enforce(userSubject(userID), key)
	if err != nil {
		return false, fmt.Errorf("authz: enforce: %w", err)
	}
	return ok, nil
}

// Permissions returns the keys granted to the user, sorted. A user holding
// "*" gets just ["*"].
func (g *Guard) Permissions(ctx context.Context, userID int64) ([]string, error) {
	s, err := g.fresh(ctx)
	if err != nil {
		return nil, err
	}
	rules, err := s.enforcer.GetImplicitPermissionsForUser(userSubject(userID))
	if err != nil {
		return nil, fmt.Errorf("authz: permissions: %w", err)
	}
	keys := make([]string, 0, len(rules))
	for _, r := range rules {
		if len(r) < 2 {
			continue
		}
		if r[1] == All {
			return []string{All}, nil
		}
		keys = append(keys, r[1])
	}
	slices.Sort(keys)
	return slices.Compact(keys), nil
}

// Catalog returns the declared permissions in a stable order.
func (g *Guard) Catalog() []Permission {
	out := make([]Permission, 0, len(g.catalog))
	for _, p := range g.catalog {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b Permission) int { return strings.Compare(a.Key, b.Key) })
	return out
}

// Invalidate tells every replica to reload the policy. Call it after the
// transaction that changed grants or memberships has committed.
func (g *Guard) Invalidate(ctx context.Context) error {
	if err := BumpVersion(ctx, g.rdb); err != nil {
		return err
	}
	if _, err := g.refresh(ctx); err != nil {
		return err
	}
	return nil
}

// BumpVersion makes every running guard reload the policy on its next
// check. Processes that change the policy without a Guard, such as the seed
// command, call it directly.
func BumpVersion(ctx context.Context, rdb redis.Cmdable) error {
	if err := rdb.Incr(ctx, versionKey).Err(); err != nil {
		return fmt.Errorf("authz: bump policy version: %w", err)
	}
	return nil
}

// fresh returns the current snapshot, reloading it when another replica
// bumped the shared version.
func (g *Guard) fresh(ctx context.Context) (*snapshot, error) {
	v, err := g.sharedVersion(ctx)
	if err != nil {
		return nil, err
	}
	if s := g.current.Load(); s != nil && s.version == v {
		return s, nil
	}
	return g.refresh(ctx)
}

func (g *Guard) refresh(ctx context.Context) (*snapshot, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	v, err := g.sharedVersion(ctx)
	if err != nil {
		return nil, err
	}
	if s := g.current.Load(); s != nil && s.version == v {
		return s, nil
	}
	policy, err := g.source.Policy(ctx)
	if err != nil {
		return nil, fmt.Errorf("authz: load policy: %w", err)
	}
	e, err := build(policy)
	if err != nil {
		return nil, err
	}
	s := &snapshot{enforcer: e, version: v}
	g.current.Store(s)
	return s, nil
}

func (g *Guard) sharedVersion(ctx context.Context) (int64, error) {
	v, err := g.rdb.Get(ctx, versionKey).Int64()
	if errors.Is(err, redis.Nil) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("authz: read policy version: %w", err)
	}
	return v, nil
}

func build(p Policy) (*casbin.Enforcer, error) {
	m, err := model.NewModelFromString(casbinModel)
	if err != nil {
		return nil, fmt.Errorf("authz: model: %w", err)
	}
	e, err := casbin.NewEnforcer(m)
	if err != nil {
		return nil, fmt.Errorf("authz: enforcer: %w", err)
	}
	if len(p.Grants) > 0 {
		rules := make([][]string, 0, len(p.Grants))
		for _, gr := range p.Grants {
			rules = append(rules, []string{roleSubject(gr.RoleID), gr.Key})
		}
		if _, err := e.AddPolicies(rules); err != nil {
			return nil, fmt.Errorf("authz: add grants: %w", err)
		}
	}
	if len(p.Memberships) > 0 {
		rules := make([][]string, 0, len(p.Memberships))
		for _, m := range p.Memberships {
			rules = append(rules, []string{userSubject(m.UserID), roleSubject(m.RoleID)})
		}
		if _, err := e.AddGroupingPolicies(rules); err != nil {
			return nil, fmt.Errorf("authz: add memberships: %w", err)
		}
	}
	return e, nil
}

func userSubject(id int64) string { return "user:" + strconv.FormatInt(id, 10) }

func roleSubject(id int64) string { return "role:" + strconv.FormatInt(id, 10) }

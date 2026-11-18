# 0001: Rewrite on mainstream libraries, PostgreSQL only

Date: 2026-11-17. Status: accepted.

## Context

The legacy backend (`go-admin/motor-backend`) is a go-admin fork on
motor-core. Its recurring defects came from structure rather than individual
mistakes: a process-global runtime and `init()` registration, support for four
SQL dialects and host-based multi-tenancy, reflection-driven generic CRUD, GORM
`Save` resurrecting rows, and six hand-written polling workers that each
re-implemented claims, recovery and cancellation.

## Decision

- Rewrite in a new repository. The legacy code is a capability reference, not
  a source to copy.
- Keep mainstream, widely used libraries: gin, GORM, Casbin, golang-jwt,
  go-redis, cobra, viper. The problems were in how they were used, so the
  fix is conventions (`docs/conventions.md`), not replacement.
- PostgreSQL only. Use its features directly (`SKIP LOCKED`, advisory locks,
  `jsonb`, `inet`).
- goose SQL migrations instead of Go migrations and `AutoMigrate`.
- asynq for every background and periodic job, replacing polling workers and
  the database-lease cron leader.
- Casbin with an in-memory model fed from `role_permission`; the permission
  key the frontend sees is the object the backend enforces.
- Single tenant. Dropped: self-registration and email recovery, cloud object
  storage, department data scope, the code generator, the demo module.
- In-house network libraries at released tags: net-connector, go-netops,
  go-vxlan, go-wireless, go-zabbix, go-netdisco, firemon, set, parser.

## Consequences

- motor-ui adapts its feature `api.ts`/`schemas.ts` to the normalised paths
  module by module; go-admin-ui stops working against this backend.
- No legacy data is migrated; nothing was in production. A database is
  initialised with `motor migrate up` (schema) and `motor seed` (permission
  tree, built-in admin role and account). Devices come from Netdisco.
- Two processes from one binary: `motor serve` (HTTP) and `motor worker`
  (asynq server and scheduler).

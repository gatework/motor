# Project conventions

These rules add to go-standards v1.2.0. Rule IDs such as `ERR-4` refer to
that standard.

## 1. Layout

```
cmd/motor/main.go       entrypoint, calls cli.Run
internal/cli            cobra commands: serve, worker, migrate, seed, version
internal/app            composition root: builds every dependency, mounts routes, registers task handlers
internal/config         configuration struct, defaults, validation
internal/platform/...   infrastructure shared by every domain (never imports a domain)
internal/{iam,system,job}  application domains
internal/netops         assembles authenticated routes, tasks, schedules and permissions
internal/netops/<domain>  device, access, circuit, diagnostic, deploy, firewall, fabric, wireless
migrations              goose SQL migrations, embedded into the binary
```

A domain package contains, as needed:

| File | Holds |
|---|---|
| `doc.go` | package comment |
| `model.go` | GORM structs with an explicit `TableName()` |
| `store.go` | `Store`: queries over `*gorm.DB`; returns domain errors; no business rules |
| `service.go` | `Service`: business rules, transactions, task enqueueing; never imports gin |
| `handler.go` | `Handler`: bind, call one service method, respond; stateless |
| `routes.go` | `(*Handler).Register`, which declares every route and its permission key |
| `task.go` | asynq task type names, payloads, constructors and handlers |
| `dto.go` | request and response bodies |
| `errors.go` | sentinel errors (`ErrCircuitNotFound`) mapped to `apperr` |

Split a file when it passes about 500 lines (FIL-3); name the parts by
concept (`deployment_execute.go`), never `utils.go`.

Domains talk to each other through exported service methods, or through a
small interface declared by the consumer (IFC-1). `architecture.yaml`
enforces that `platform` never imports a domain and that nothing imports `cli`.

## 2. Naming

- Packages: one short lowercase noun (`deploy`, `circuit`). No `utils`,
  `common`, `models`, `types`, `base`, `helpers`.
- Tables: plural snake_case, grouped by domain (`circuits`, `deployment_targets`).
  Casbin and goose own their tables (`casbin_rule`, `goose_db_version`).
- Routes: plural kebab-case resources under `/api/v1`
  (`/netops/circuits/:id`, `/netops/device-groups`). Actions that are not CRUD are
  sub-resources with POST (`/netops/deployments/:id/execute`).
- Permission keys: `module:resource:action`, for example
  `network:circuit:list`. The same key is checked by the backend and sent to
  the frontend.
- Sentinel errors `ErrX`, error types `XError` (NAM-6). Initialisms keep
  their case (`ID`, `IP`, `URL`, `VLAN`).
- No `Manager`, `Helper`, `Processor` suffixes; name what the type is.

## 3. HTTP contract

- Every JSON response is an envelope:
  `{"requestId": "…", "code": 200, "msg": "ok", "data": …}`.
  On failure `code` equals the HTTP status, `msg` is safe to show to an
  operator, and `reason` is a stable machine code (`circuit.not_found`).
- Pages: query `pageIndex` (1-based) and `pageSize` (default 20, max 200);
  `data` is `{"list": [], "count": n, "pageIndex": i, "pageSize": s}`.
- IDs are JSON numbers (`int64`). Times are RFC 3339 strings.
  Enumerations are lowercase strings (`"active"`), never magic integers.
- Optimistic locking: versioned resources return `version`; updates send it
  back and get 409 `conflict` when it no longer matches.
- Idempotent creates of asynchronous work accept `requestKey` (UUID).
- Bulk delete is `DELETE /things` with body `{"ids": [...]}`; single delete
  is `DELETE /things/:id`.
- Handlers use `httpx.Bind*` helpers and `httpx.OK`, `httpx.Respond`,
  `httpx.Fail`. Never write `c.JSON` directly.

## 4. Errors

- `internal/platform/apperr` defines `Kind` (invalid, unauthenticated,
  forbidden, not_found, conflict, unavailable, internal) and
  `*apperr.Error{Kind, Reason, Message}`.
- Domains declare sentinels with `apperr.New(kind, reason, message)` and
  wrap causes with `fmt.Errorf("…: %w", err)`.
- `httpx.Fail` maps the kind to an HTTP status. Unclassified errors become
  500 `internal_error`; their text is logged with the request ID and never
  returned.
- Log an error once, at the HTTP or task boundary (ERR-4). Services return
  errors; they do not log and return.
- Never put credentials, tokens or raw device output in errors (ERR-5).

## 5. Database (GORM on PostgreSQL)

- One `*gorm.DB` constructed in `internal/app`; every query uses
  `db.WithContext(ctx)`.
- **Never call `Save`.** It inserts when the row is gone and silently
  resurrects deleted data. Create with `Create`, update with
  `Model(&T{}).Where(...).Updates(map[string]any{...})` or `Select(...)`.
- Check every `.Error`. Check `RowsAffected` after conditional updates and
  deletes; zero means not found or a version conflict, decide which with a
  follow-up existence query only if the caller needs the distinction.
- Versioned rows: `WHERE id = ? AND version = ?` and `version = version + 1`.
- Transactions: `db.Transaction(func(tx *gorm.DB) error { ... })` only.
  Pass `tx` down explicitly; never stash it.
- Row locks: `clause.Locking{Strength: "UPDATE", Options: "SKIP LOCKED"}`
  for queues of rows; `pg_advisory_xact_lock` for named critical sections.
- Schema comes only from `migrations/*.sql` (goose). `AutoMigrate` is never
  called. A test applies the migrations and checks every model against the
  live columns.
- Applied migrations are never edited; add a new one.
- `gorm.DeletedAt` soft delete only where history must stay visible
  (users, roles). Everything else is deleted for real.
- Build list filters explicitly in the store. No reflection-driven search tags.
- Map `gorm.ErrRecordNotFound` to the domain's not-found sentinel and PG
  unique violations (`gorm.ErrDuplicatedKey`, `TranslateError` is on) to a
  conflict.

## 6. Tasks (asynq)

- Task type names are `domain:action` (`device:sync`, `deploy:target`).
- Payload is JSON with the row ID (and request ID for log correlation) only.
- A handler first claims its row with a conditional update
  (`status = 'queued'` → `'running'`). Losing the claim is not an error.
- Enqueue with `asynq.TaskID` derived from the row so duplicates collapse.
- Read-only device work may retry with bounded attempts. Device writes use
  `asynq.MaxRetry(0)`; an uncertain outcome quarantines the device.
- Cancellation sets the row to `cancelling` and calls
  `Inspector.CancelProcessing`; handlers honour `ctx.Done()`.
- Queues: `critical` (deploy), `default` (collection, sync, import),
  `analysis` (firewall analysis and design), `low` (sweeps, housekeeping).
- Periodic work is declared through the asynq scheduler in the worker role,
  never with `time.Ticker` loops in the API process.
- One documented exception: diagnostics (`internal/netops/diagnostic`) run as
  child processes of the API, because they are interactive, last at most
  two minutes and an iperf3 server must listen on the API host. Their state
  and output still live in PostgreSQL, so any replica can serve a poll or a
  cancellation. Do not extend this exception without an ADR.

## 7. Concurrency and lifecycle

- `ctx` first on everything that blocks; never stored in a struct (CON-1).
- Every goroutine has an owner that waits for it (CON-2); prefer
  `errgroup` or `sync.WaitGroup.Go`.
- Process shutdown: `signal.NotifyContext` cancels the root context; the HTTP
  server and asynq server shut down within `shutdown.timeout`.

## 8. Logging

- `log/slog` JSON handler built in `internal/app`; libraries receive a
  `*slog.Logger`.
- Static messages, snake_case keys (`request_id`, `device_id`).
- `fmt.Print*` and `log.*` only in `cmd` and `internal/cli`.

## 9. Tests

- Table-driven, `t.Run`, `t.Parallel` where safe, compare with `go-cmp`.
  No testify (depguard denies it).
- Store and service tests run against PostgreSQL when
  `MOTOR_TEST_DATABASE_URL` is set and skip otherwise. Each test creates a
  fresh schema.
- Device interaction is tested with net-connector's `connectortest` and
  scripted test sessions.
- Parsers and decoders get fuzz tests.

## 10. Configuration

- `config.yml` holds non-secret settings; `MOTOR_*` environment variables
  override any key (`MOTOR_HTTP_ADDR`). Secrets (JWT secret, database URL
  password, Netdisco/Zabbix tokens, device credentials, the account security
  key) come from the environment only.
- Configuration is read once at startup and validated before anything opens.

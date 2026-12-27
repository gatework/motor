# motor

Backend of motor, a network-operations platform. Go, gin, GORM on
PostgreSQL, Casbin, asynq on Redis.

## Joint diagnostics and change review

Read the [cross-repository review](docs/assurance-review.md) and [upgrade and operations guide](docs/assurance.md) for migrations 37–42,
SDK integration, binding permissions and recovery. See [go.mod](go.mod)
for the SDK versions. Run
`GOWORK=off make check` and `GOWORK=off make build` from this repository.
During cross-repository
development, keep the three SDKs beside Motor. With Go 1.27.5, run
`make check-workspace` and `make build-workspace`.

## Upgrade to v0.7.0

Drain pending writes, reconcile outstanding receipts and stop the API and workers.
Back up PostgreSQL and the snapshot archive. Apply `motor migrate up` and
`motor seed`. Confirm migration 42 before starting the new API and workers
with writes disabled. Manually assign each managed Fabric target to
`execution_owner: motor`. Recollect, preview and obtain independent approval
before enabling writes. Previous review documents remain historical records.

For Firemon, recollect or reimport the original configuration with model 20.
Rebuild plans and obtain fresh approvals. Reimporting the same archived input
preserves its previous observation time.

## Upgrade to v0.3.0

Pair this API with motor-ui v0.3.0. Back up PostgreSQL and the configured snapshot archive, stop the API and workers, then run `motor migrate up` and `motor seed` with the existing settings. The upgrade from v0.2.0 applies migrations 29–36. Restart the API and workers and check `/readyz` before serving the new frontend.

Keep `MOTOR_FIREMON_SNAPSHOT_DIR` pointed at the existing archive. Snapshots made with model 15 can be browsed. To use their source for new designs, preview and import the original configuration against the current snapshot with model 16. Configure the console origin and SMTP relay on both the API and workers to enable password recovery.

## Run

```sh
cp .env.example .env && $EDITOR .env   # then export it, e.g. `set -a; . ./.env; set +a`
go run ./cmd/motor migrate up          # apply the schema
go run ./cmd/motor seed                # permission tree, admin role, admin account (idempotent)
go run ./cmd/motor serve --with-worker # API on :8000 plus the task worker, for development
```

With Docker, the workspace's dev compose file runs this repository as the
`backend-v2` service on port 8001 (`Dockerfile.dev` migrates, seeds and
serves with the worker). `Dockerfile` builds the production image, whose
entrypoint is `motor` (default command `serve`). `config.example.yml`
documents every non-secret setting.

In production run `motor serve` and `motor worker` as separate processes;
both are stateless and scale horizontally. Every setting can come from a
YAML file (`-c config.yml`) or a `MOTOR_*` variable (`http.addr` →
`MOTOR_HTTP_ADDR`).

| Endpoint | Purpose |
|---|---|
| `GET /healthz` | liveness |
| `GET /readyz` | database, Redis and schema readiness |
| `GET /metrics` | Prometheus, bearer `MOTOR_METRICS_TOKEN` |
| `/api/v1/...` | the API, see `docs/capabilities.md` |

### Upgrade to Firemon

Stop the API and worker before applying migration 28. Run `motor migrate up`
and `motor seed`, then start the API, worker and UI from the same revision of
the Firemon contract. The backend uses `/api/v1/netops/firemon` and the UI
uses `/network/firemon`.

Use `firemon.snapshot_dir` or `MOTOR_FIREMON_SNAPSHOT_DIR` for the existing
snapshot directory. If you adopt the new default `data/firemon`, move the
existing archive there before starting the worker. Queued database jobs are
resubmitted by the Firemon recovery task under the new task names.

## Develop

```sh
make check                                         # the delivery gate
MOTOR_TEST_DATABASE_URL=postgres://… go test ./... # include PostgreSQL integration tests
MOTOR_TEST_REDIS_ADDR=localhost:6379 …              # also run the HTTP end-to-end tests (flushes Redis DB 15)
```

Read `AGENTS.md` and `docs/conventions.md` before changing code.

# motor

Backend of motor, a network-operations platform. Go, gin, GORM on
PostgreSQL, Casbin, asynq on Redis.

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
MOTOR_TEST_REDIS_ADDR=localhost:6379 …              # also run the HTTP and managed execution tests (dedicated test Redis)
```

The HTTP suite flushes Redis DB 15. The FireMon managed-execution test uses DB 14, consumes its own queued messages, and checks per-command receipts against a simulated PAN-OS session.

Read `AGENTS.md` and `docs/conventions.md` before changing code.

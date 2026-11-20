Follow [go-standards/STANDARD.md v1.2.0](https://github.com/gatework/go-standards/blob/v1.2.0/STANDARD.md); run `make check` before delivery.

# motor

Backend of motor, a network-operations platform: device inventory, circuits,
configuration deployment, diagnostics, firewall, fabric and wireless work
against real network devices. Maturity: not in production; no compatibility
is promised (GEN-1).

Read before changing code:

- `docs/conventions.md`: the binding project conventions (layout, GORM, errors, tasks, HTTP).
- `GLOSSARY.md`: domain terms. Update it before introducing a new concept.
- `docs/capabilities.md`: the API inventory and its mapping from the legacy backend.
- `docs/adr/`: why the stack is what it is.

## Ground rules

- Stack: gin, GORM (PostgreSQL only), Casbin, asynq, goose, cobra, viper, slog.
  Use mainstream libraries; do not build in-house frameworks around them.
- Package by business domain under `internal/`; infrastructure lives in
  `internal/platform/` and never imports a domain package.
- `internal/netops/circuit` is the reference module. New modules copy its file layout.
- Dependencies are constructed in `internal/app` and injected. No `init()`
  registration, no package-level mutable state, no global DB.
- Services never import gin. Handlers bind, call one service method, respond.
- Never use GORM `Save`. Updates name their columns, carry the `version`
  predicate where the row is versioned, and check `RowsAffected`.
- Long-running or device work runs as an asynq task. The PostgreSQL row is
  the source of truth; the task payload carries only its ID.
- A task that writes to a device never retries. An unknown outcome
  quarantines the device (see `GLOSSARY.md`).
- Secrets come from environment variables only and never appear in logs,
  errors or responses.

## Commits

`type+emoji: 中文描述`, for example `feat✨: 新增专线流量查询`, `fix🐛: …`,
`refactor🎨: …`, `docs📝: …`, `chore🔧: …`, `test✅: …`. One verifiable change
per commit; keep refactors separate from behaviour changes. Do not push or
tag without explicit authorisation.

# Frontend contract changes

What motor-ui changes to talk to this backend instead of the legacy one.
`docs/capabilities.md` maps every endpoint; this page lists the rules that
apply everywhere.

## Network operations

Network requests use `/api/v1/netops`. Session, IAM, system and jobs are mounted under `/api/v1`. The OpenAPI document in `docs/netops.openapi.yaml` describes the cross-domain activity feed, configuration comparison and raw-script approval.

## Shared response conventions

- Envelope `{requestId, code, msg, data}`; `code === 200` is success.
  `lib/http.ts` keeps unwrapping `data` and turning other codes into
  `ApiError`.
- Pagination: `pageIndex` (1-based) and `pageSize` in the query; pages are
  `{list, count, pageIndex, pageSize}`.
- IDs are JSON numbers.
- Permission keys keep the `module:resource:action` shape; `*` and
  `module:*` grants still match everything below them.
- Optimistic locking through `version`; a stale write answers 409.

## Changed everywhere

| Area | Legacy | Now |
|---|---|---|
| HTTP status | always 200, error code in the body | the status equals `code` (4xx/5xx on failure) |
| Error detail | `msg` only | `msg` for people, `reason` for code (`circuit.not_found`); branch on `reason`, never on `msg` |
| Paths | `sys-user`, `network-device`, `sysjob`, `network-fabrics` | plural kebab-case resources: `users`, `devices`, `jobs`, `fabrics` |
| Non-CRUD actions | `PUT role-status`, `GET job/start/:id` | sub-resources: `PUT roles/:id/status`, `POST jobs/:id/enable` |
| Status fields | `"2"`, `1`, `"0"` | lowercase string enums: `active`/`disabled`, `enabled`/`disabled`, … |
| Times | mixed strings and millisecond numbers | RFC 3339 strings; dates without time as `2006-01-02` |
| Bulk delete | `DELETE /x` with `{ids}` | unchanged shape; single delete is `DELETE /x/:id` |

## Session

| Legacy | Now |
|---|---|
| `GET captcha` → `{data: dataURI, id}` at the envelope root | `GET captcha` → `data: {id, image}` |
| `POST login` → `{token, expire}` at the root, or `{mfaRequired, challengeToken}` | `POST session` → `data: {token, expiresAt}` or `data: {mfaRequired, challengeToken, expiresIn}` |
| `POST login` with `challengeToken` + code | `POST session/mfa` with `{challengeToken, code}` or `{challengeToken, recoveryCode}` |
| `POST logout` | `DELETE session` (revokes every token of the user) |
| — | `POST session/refresh` → a new token |
| `GET getinfo` → `{userId, userName, roles, permissions, buttons, …}` | `GET me` → `{userId, username, name, avatar, departmentId, roles: string[], permissions: string[]}` |

The login form sends `{username, password, captchaId, captcha}`.

## Roles and permissions

- The role editor reads the permission tree from `GET permissions` and
  sends `permissions: string[]` (keys) with the role; no menu IDs.
- A user holds several roles: `roleIds: number[]`.
- Menus no longer come from the backend at all; motor-ui already defines
  them. Department data scope is gone.

## Jobs

- `kind` is `http` or `builtin`; `target` is the URL or the builtin name
  (`GET jobs/builtins`).
- Run logs are stored per run: `GET jobs/:id/runs`, `GET job-runs/:id`.
  The WebSocket log console is gone; poll instead.

## Network

- Devices: `status`, `role`, `type` strings; manual fields need
  `groupSource` and `classificationSource` (`auto` returns a field to
  sync control).
- `GET/PUT devices/:id/connection` returns `readReady` and `reason` for reads,
  and `writeReady` and `writeReason` for writes. A pending device with working
  credentials has `readReady=true` and `writeReason=device_pending`.
- Diagnostics: run IDs are numbers; output is polled from
  `GET diagnostics/:id`.
- Deploy (legacy "delivery"): `deployments` replaces `network-delivery/orders`;
  a create needs a UUID `requestKey`; execute sends `{version}`; retry sends
  a new `{requestKey}`.


## Network operations workflows

| Operator entry | Request and evidence contract |
|---|---|
| Device details | `devices/:id/capabilities` includes `connection` and, for authorized Fabric members, `fabricId`. Open a domain directly using the inventory device ID. Quarantine details return the active lease and a page of release receipts. A release submits the exact `occurrenceId` plus a nonblank investigation reason. A stale occurrence returns 409. |
| Wireless localization | Render controller AP/online/client totals alongside the evidence for the corresponding dimension. Cross-controller MAC matches retain each row's `observedAt` and `coverage`. A partial or expired observation can locate a previous sighting. Only a current complete and identified observation can authorize a managed unblock. |
| Circuit traffic | Render each A/Z receive/transmit direction independently. Read `state`, `stale` and `partial` as separate fields. An empty series carries no measurement. A fresh sample of zero is a measurement. Utilization uses the configured circuit bandwidth and only fresh usable samples. |
| Fabric | `segments[].consistent` is true, false or null. Use per-device completeness to identify the leaf requiring collection. `changeKinds` advertises supported increments and blocking reasons. Findings are paginated and can be anchored to an assessment or a finding. |
| Firewall inventory | `GET firewalls/appliances` already contains device, connection and member summaries. Use the appliance ID for onboarding and the device ID for inventory links. `includeArchived=true` enables historical instance search. `POST appliances/onboard` returns clusters and instance IDs. A subsequent `POST collections` requires collect permission and its own request key. |
| Firewall review | `activeApplianceId=0` means unconfirmed. The representative changes through a versioned `switchover`, independent of observed roles. `policyContextId` identifies common domain/scope. `latestSnapshot`, `lastObservedAt`, `currentSnapshotId`, `basisUsable` and `basisReason` distinguish recent observation from usable evidence. Archive and lifecycle report links use the original instance, snapshot and job IDs. |

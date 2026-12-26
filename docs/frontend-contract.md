# Frontend contract changes

What motor-ui changes to talk to this backend instead of the legacy one.
`docs/capabilities.md` maps every endpoint; this page lists the rules that
apply everywhere.

## Network operations

Network requests use `/api/v1/netops`. Session, IAM, system and jobs are mounted under `/api/v1`. The OpenAPI document in `docs/netops.openapi.yaml` describes the cross-domain activity feed, configuration comparison, approval and the FireMon console.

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
- For a metadata edit, omit `permissions` from `PUT roles/:id` to preserve the latest grants. Passing an array still replaces grants and an empty array clears them. The permission editor uses `PUT roles/:id/permissions` with the selected keys.
- A user holds several roles: `roleIds: number[]`.
- `GET navigation` returns the published system and audit menu filtered to the current account. Motor UI resolves the returned page keys against its registered routes. The menu editor reads `GET navigation/config` and `GET navigation/defaults`. Publish with `PUT navigation/config` or restore the defaults with `POST navigation/reset`, using the version last read. Access to the editor requires `system:menu:list` and publishing requires `system:menu:edit`. Menu visibility and API permission checks are independent.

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
| Fabric | `segments[].consistent` is true, false or null. Use per-device completeness to identify the leaf requiring collection. `changeKinds` advertises supported increments and blocking reasons. Findings are paginated and can be anchored to an assessment or a finding. On HTTP 409 with `fabric.plan_unavailable`, prompt the operator to collect fresh evidence and create a new preview with a new request key. Keep the previous record available in history. |
| Firewall inventory | `GET firemon/appliances` already contains device, connection and member summaries. Use the appliance ID for onboarding and the device ID for inventory links. `includeArchived=true` enables historical instance search. `POST appliances/onboard` returns clusters and instance IDs. A subsequent `POST collections` requires collect permission and its own request key. |
| Firewall review | `activeApplianceId=0` means unconfirmed. The representative changes through a versioned `switchover`, independent of observed roles. `policyContextId` identifies common domain/scope. `latestSnapshot`, `lastObservedAt`, `currentSnapshotId`, `basisUsable` and `basisReason` distinguish recent observation from usable evidence. Archive and lifecycle report links use the original instance, snapshot and job IDs. |

## FireMon console

Use `/api/v1/netops/firemon` for the complete firewall workflow. Look up physical connection settings by appliance ID at `GET appliances/:id/connection`. The result includes the mapped inventory device ID, connection version and separate read/write readiness. `PUT` accepts `{version,profile,protocol,port}`. Both routes require FireMon list permission. Read requires device query permission and write requires device connection permission.

Create a managed deployment with `POST drafts/:id/deployments` and the reviewed `{version,instanceId,requestKey,title}`. The source must still be verified. `GET deployments/options` publishes the execution switch. The list accepts `keyword`, `status`, `mine`, `pageIndex` and `pageSize`. It counts and pages only `firemon-policy` deployments. All review endpoints require `network:firemon:list` and the corresponding deployment permission.

Open `GET deployments/:id` for targets, events, current version and approval. Open `GET deployments/:id/targets/:targetId` for command receipts. `PUT deployments/:id/approval` binds an independent approval to a specific version and RFC 3339 time window. `POST deployments/:id/execute` requires the resulting version. `POST deployments/:id/cancel` accepts an empty body. A deployment from another resource returns 404, as does a target belonging to a different deployment. To prepare a new attempt, return to the source draft for review. A FireMon draft can be prepared while execution is disabled. The batch submission may include `batchId`, `rowKey`, and `sourceOrderId`. The server verifies the source, ownership and design. Plans which modify existing rules require `acceptModifications: true`. `GET deployments/workspace` pages the reviewed evidence and events. Approve can include a comment. Independent reviewers may return an unapproved version with `POST deployments/:id/return` and `{version,reason}`. For a pre-write failure, `POST deployments/:id/retry` accepts `{version,requestKey}` and revalidates the design to create a separate draft. `POST deployments/:id/reconcile` accepts `{version}` and checks a later collection from the current device against the approved result fingerprint. Device quarantine has its own release process.

## Account recovery and audit cleanup

The public `GET /api/v1/password-recovery/options` returns `enabled`. When
enabled, `POST /api/v1/password-recovery/requests` accepts `{email}` and
returns `{cooldownSeconds}` irrespective of account existence. A worker sends
the link only for a unique registered mailbox on an active account. The link
carries its credential in the URL fragment of `/user/reset-password`. Opening the form sends `{token}` to `POST /api/v1/password-recovery/validate`. Submit
`{token,password}` to `POST /api/v1/password-recovery/reset`. It expires after
15 minutes. A successful reset invalidates other sessions, pending sign-in
challenges, and previous recovery links. MFA remains enrolled. When email
delivery is disabled, present the administrator-assisted reset workflow.

Updating one's own registered mailbox through `PUT /me/profile` also requires
`currentPassword`. An administrator editing another user's mailbox requires
both `system:user:edit` and `system:user:reset`. `GET /me` exposes a boolean
`isAdministrator` derived from membership in the active built-in admin role.
Manual audit cleanup through `DELETE /audit` additionally requires this
membership and `system:audit:remove`.

## FireMon console

The following paths are relative to `/api/v1/netops/firemon`.

Older snapshots keep their original object identifiers, references and archived configuration. When a historical parser differs, native lines matched to the verified source have `resolution: native-only`. To prepare a new design on such a device, import the original configuration file against the current snapshot. Motor publishes a new model revision, retains the historical snapshot and preserves the prior observation time when the import contains the same bytes and supplies no new capture time.

| Page operation | Motor contract |
| --- | --- |
| Preview a device configuration, then publish it | `POST instances/:id/import-preview` parses the upload and returns `baseSnapshotId`. Pass that value as `expectedSnapshotId` to `POST instances/:id/imports` to create the job. The configuration drawer reads the published source from `GET snapshots/:id/source`. |
| Inspect device collection and configure its schedule | `GET configuration-overview`, `GET collection-records` and `GET collection-schedules` supply the device workbench. `PUT instances/:id/collection-schedule` saves the reviewed plan. `POST collections/:id/retry` retries the selected failed target. |
| Inspect objects, native evidence and references | `GET snapshots/:id/objects/:kind` supplies the catalogue. `GET snapshots/:id/relations` supplies the reference graph for that same snapshot. Query permission controls access to configuration evidence. |
| Save reviewed zone ownership | `PUT domains/:id/ownership-routes` commits the staged changes together. Analysis results carry their snapshot and ownership basis. |
| Review risk and grant a time-limited exception | `POST snapshots/:id/risk-reviews` saves an immutable review. `GET snapshots/:id/governance` supports an optional `at` query for historical review. Use `PUT snapshots/:id/risk-settings`, `POST snapshots/:id/risk-exceptions` and `POST risk-exceptions/:id/revoke` for changes to controls and exceptions. |

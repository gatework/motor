# Capability inventory

The legacy backend's HTTP surface (`go-admin/motor-backend`, HEAD `fb79f1a8`)
and where each capability lives in this repository. Paths are under
`/api/v1`. Network resources use `/api/v1/netops` as their base. **Phase** is the implementation phase from the rewrite plan;
**Status** is updated as work lands (`todo`, `done`, `dropped`).

Legacy conventions replaced everywhere: mixed path styles become plural
resources; integer/string `status` mixes become string enums; Casbin path
rules become permission keys; GET-for-write disappears.

## Session and account (iam) — phase 1/2

| Legacy | New | Permission | Phase | Status |
|---|---|---|---|---|
| GET `captcha` | GET `captcha` | public | 1 | done |
| POST `login` (password+captcha, or MFA challenge) | POST `session` | public | 1 | done (MFA step: phase 2) |
| POST `logout` | DELETE `session` | authenticated | 1 | done |
| — (refresh removed in legacy) | POST `session/refresh` | authenticated | 1 | done |
| GET `getinfo` | GET `me` | authenticated | 1 | done |
| GET `user/profile` | GET/PUT `me/profile` | authenticated | 2 | done |
| PUT `user/pwd/set` | PUT `me/password` (returns a fresh token) | authenticated | 2 | done |
| POST `user/avatar` | PUT `me/avatar` (multipart `file`) | authenticated | 2 | done |
| GET `account/mfa`, POST `account/mfa/{setup,cancel,enable,disable,regenerate}` | GET `me/mfa`, POST `me/mfa/{setup,cancel,enable,disable,recovery-codes}`; POST `session/mfa` completes a challenged login | authenticated | 2 | done |
| `account/settings`, `account/registration/email`, `account/register`, `account/password/{forgot,reset}`, `account/registration-policy` | — | — | — | dropped |

## System administration (iam, system, job) — phase 2

| Legacy | New | Permission | Status |
|---|---|---|---|
| `sys-user` CRUD, `user/status`, `user/pwd/reset` | `users`, `users/:id`, `PUT users/:id/status`, `PUT users/:id/password`, `DELETE users` | `system:user:{list,query,create,edit,remove,reset}` | done |
| `role` CRUD, `role-status`, `roleMenuTreeselect/:id` | `roles`, `roles/:id` (carries `permissions`), `roles/options`, `PUT roles/:id/permissions`, `PUT roles/:id/status`, `DELETE roles` | `system:role:*` | done |
| `roledatascope`, `roleDeptTreeselect/:id` | — | — | dropped (data scope) |
| `menu` CRUD, `menurole` | `GET navigation` for the current user, versioned menu publish/reset under `navigation`, and `GET permissions` for the permission tree | `system:menu:list`, `system:menu:edit`, `system:permission:list` | done |
| `dept` CRUD, `deptTree` | `departments` (tree), `POST departments`, `PUT/DELETE departments/:id` | `system:department:*` | done |
| `post` CRUD | `posts`, `PUT posts/:id`, `DELETE posts` | `system:post:*` | done |
| `dict/type`, `dict/data`, `dict-data/option-select` | `dictionaries`, `GET dictionaries/:id`, `dictionaries/:id/entries`, `dictionary-entries/:id`, `dictionary-options/:code` | `system:dictionary:*` | done |
| `config` CRUD, `configKey/:key`, `set-config`, `app-config` | `GET settings`, `PUT settings/:key`, `GET public/settings` (keys are declared in code) | `system:setting:*` | done |
| `public/uploadFile` | avatar upload only (`me/avatar`); files served under `/uploads` | authenticated | done |
| `sys-api` | `GET system/routes` (read-only route catalogue) | `system:route:list` | done |
| `sys-login-log`, `sys-opera-log`, `operlog/clean` | `audit/logins`, `audit/operations`, `DELETE audit?before=` | `system:audit:{list,remove}` | done |
| `server-monitor` | `GET system/host` | `system:host:view` | done |
| `health`, `ready`, `metrics` | `GET /healthz`, `GET /readyz`, `GET /metrics` (bearer) | public / token | done |
| `sysjob` CRUD | `jobs`, `jobs/:id`, `jobs/builtins`, `DELETE jobs` | `system:job:{list,query,create,edit,remove}` | done |
| POST `job/start/:id`, `job/remove/:id` | POST `jobs/:id/enable`, `jobs/:id/disable`, `jobs/:id/run` | `system:job:{edit,run}` | done |
| WebSocket `/ws/:id/log` tailing a log file | `GET jobs/:id/runs`, `GET job-runs/:id` (output stored per run) | `system:job:query` | done |

## Inventory (device) — phase 3

| Legacy (`network-device*`) | New | Permission | Status |
|---|---|---|---|
| GET list / `:id` / PUT `:id` | `devices`, `devices/:id` (PUT carries `version`, `groupSource`, `classificationSource`) | `network:device:{list,query,edit}` | done |
| Device serial conflict | `POST devices/:id/confirm-identity` with `version`, `identityGeneration`, current pending `serial` and `reason` | `network:device:confirm-identity` | done |
| GET `options` | `devices/options` | `network:device:list` | done |
| GET `sync-status`, POST `sync` | `GET devices/sync`, `POST devices/sync` (task `device:sync`) | `network:device:{list,sync}` | done |
| GET `export` | `GET devices/export` (CSV) | `network:device:export` | done |
| PUT `assign-group` | `PUT devices/group` | `network:device:edit` | done |
| `network-device-group` CRUD | `device-groups` (tree with counts), `device-groups/:id` | `network:device-group:*` | done |

Inventory publishes a Netdisco refresh only after all pages pass identity validation. A changed known serial preserves the previous facts and sets `identityConflict` and `pendingSerial`. Confirm the latest nonempty candidate after investigating the device and releasing any lease. Confirmation archives the decision, advances `identityGeneration` and returns the device to `pending`. Rediscover and activate the device before use. Recheck all bindings for the new generation.

## Circuits (circuit) — phase 3, reference module

| Legacy (`network-circuit*`) | New | Permission | Status |
|---|---|---|---|
| list / `:id` / create / update / delete | `circuits`, `circuits/:id`, `DELETE circuits/:id?version=` | `network:circuit:{list,query,create,edit,remove}` | done |
| `options`, `export` | `circuits/options`, `circuits/export` | `network:circuit:{list,export}` | done |
| `zabbix/hosts`, `zabbix/items` | `zabbix/hosts`, `zabbix/hosts/:hostId/items` | `network:circuit:edit` | done |
| `:id/traffic?period=` | `circuits/:id/traffic?period=` (1h, 6h, 24h, 7d) | `network:circuit:traffic` | done |

Zabbix host and item IDs are decimal strings. Both option endpoints return `items` and `hasMore`. New and changed rate bindings require live ownership and unit checks. Traffic uses Unix seconds, history through 24h and trends for 7d. For each series, inspect `state`, `lastSampleAt`, `partial`, `stale`, `missing`, `truncated` and `invalid`. Rates in `points[].bps`, `currentBps` and `peakBps` may be null. Preserve observed zero values.

## Port diagnosis and bindings (assurance)

| Operation | Endpoint | Permission |
|---|---|---|
| Start or replay a diagnosis | `POST assessments` with a UUID `requestKey` | `network:assurance:query` |
| Inspect the caller's diagnosis | `GET assessments/:id` | `network:assurance:query` |
| Page through current and unresolved bindings | `GET port-bindings?deviceId=` | `network:assurance:query` |
| Set a manual binding | `POST port-bindings` (version zero) or `PUT port-bindings/:id` with the current version | `network:assurance:edit` |

Select a device and port, a circuit, an exact IP or MAC, or a fabric and VNI. Fabric and VNI filters constrain endpoint searches. Without either filter, Netdisco can locate inventory ports independently. Paths retain separate coverage, ownership and source timestamps. A `complete` diagnosis can report a degraded port. Inspect each source's evidence before acting.

Bindings belong to one inventory generation and canonical interface. A manual selection takes precedence. Automatic matches require a complete path and edit permission to persist. Resolve ambiguous or pending matches explicitly. Netdisco uses the exact server port name. An optional endpoint requires fresh MAC learning and an IP query additionally requires a current IP binding with a known VRF. Zabbix bindings identify the host and the `status`, `in` or `out` items. Active circuit monitoring must remain covered.

## Device access (access) — phase 3

| Legacy | New | Permission | Status |
|---|---|---|---|
| `network-delivery/devices/:id/connection`, `network-firewall/devices/:id/connection` | `GET/PUT devices/:id/connection`, `GET connection-profiles` | `network:device:{query,connection}` | done |
| lease quarantine cleared by SQL | `GET leases`, `GET leases/:deviceId` (lease and paginated release receipts), `POST leases/:deviceId/release` with occurrence ID and investigation reason; periodic task `access:sweep` | `network:lease:{list,release}` | done |

## Diagnostics (diagnostic) — phase 4

| Legacy (`network-diagnostics`) | New | Permission | Status |
|---|---|---|---|
| GET `server` | `GET diagnostics/server` | `network:diagnostic:run` | done |
| POST `jobs`, GET/DELETE `jobs/:id` | `POST diagnostics`, `GET/DELETE diagnostics/:id` (state and output in `diagnostic_runs`) | `network:diagnostic:run` | done |

## Deploy (deploy, legacy "delivery") — phase 4

| Legacy (`network-delivery`) | New | Permission | Status |
|---|---|---|---|
| GET `options` | `deployments/options` | `network:deploy:list` | done |
| GET `devices` | `devices` + `devices/:id/connection` (inventory and readiness) | `network:device:list` | done |
| `orders` list/create, `orders/:id` get/edit | `deployments`, `deployments/:id` (create needs `requestKey`) | `network:deploy:{list,query,create,edit}` | done |
| `orders/:id/{execute,cancel,retry}` | `deployments/:id/{execute,cancel,retry}` (tasks `deploy:start`, `deploy:target`, periodic `deploy:recover`) | `network:deploy:{execute,cancel,retry}` | done |
| `orders/:id/targets/:targetId` | `deployments/:id/targets/:targetId` (output and receipts) | `network:deploy:query` | done |

## Firemon — phase 5

Prefix `firemon`. Keys `network:firemon:{list,query,import,edit,design,collect,onboard}`. Online collection and backup imports share the registered device instance and its current snapshot. Convergence and migration use a pinned complete snapshot and produce review artifacts.

The live PAN-OS adapter refuses generic commits with `candidate_isolation` before sending changes. A shared candidate requires ownership of both device locks and a fresh baseline check under those locks. Motor does not yet provide those guarantees. The simulated deployment test covers the worker and its receipts only.

| Area | New | Status |
|---|---|---|
| Inventory | `firemon/options`, `firemon/domains` (+POST, PUT/DELETE `:id?version=`), `firemon/instances` (+POST, `:id`, PUT/DELETE), `instances/:id/{settings,coverage}` | done |
| Physical inventory | `GET firemon/appliances` filters by device, group, vendor, cluster, state and keyword. Each row carries connection readiness, current and archived instances. `POST appliances/discover`, `appliances/onboard`, `appliances/:id/{ignore,restore,offboard}` require onboarding permission. | done |
| HA representation | `GET firemon/clusters[/:id]`, `PUT clusters/:id`, `POST clusters/:id/{members,switchover}`. The cluster domain is the default for new contexts. A switchover records actor, time, member and version. | done |
| Collection | `firemon/collections` (+POST `{requestKey, kind: login_test|capture, instanceIds}`), `collections/:id`, `collections/:id/cancel` → task `firemon:collect` | done |
| Import | `firemon/instances/:id/imports` (+POST), `imports/:id`, `imports/:id/cancel` → task `firemon:import` | done |
| Snapshot browse | `instances/:id/snapshots`, `snapshots/:id`, `snapshots/:id/objects/:kind`, `objects/:id`, `objects/:id/references` | done |
| Policy query | `normalize`, `requests` (+`:id`), `requests/:id/analyses`, `analyses/:id`, `analyses/:id/cancel` → task `firemon:analyze` | done |
| Design | `drafts` (+`:id`, `:id/reanalyze`, `:id/cancel`) → task `firemon:design` | done |
| Reviewed deployments | `POST drafts/:id/deployments` requires FireMon design and deployment create. `GET deployments[/options]`, `GET deployments/:id[/targets/:targetId]`, `PUT deployments/:id/approval`, and `POST deployments/:id/{execute,cancel}` are scoped to managed FireMon policies. Require FireMon list plus the respective deployment action. | done |
| Recovery | periodic `firemon:discover` and `firemon:recover` | done |
| Physical connection settings | `GET/PUT firemon/appliances/:id/connection` resolves the physical inventory device, requires `network:firemon:list` plus `network:device:{query,connection}`, and uses the connection version. | done |
| Device registration and zone bindings | `POST firemon/instances` accepts an offline source or a member context. Creating a new physical registration by management IP additionally requires onboarding permission. `PUT instances/:id` moves the logical context. `PUT instances/:id/settings` changes its protection scope across live members. | done |
| Convergence and migration | `GET/POST firemon/snapshots/:id/lifecycle`, `GET firemon/lifecycle/:id`, `POST firemon/lifecycle/:id/cancel` | done |

## Fabric (fabric) — phase 6

Prefix `fabrics`. Keys `network:fabric:{list,query,edit,collect,preview,approve,execute}`. Change execution is off unless `fabric.changes_enabled`. A second operator approves the draft and its execution window. The API and worker both check the window before starting work.

Motor uses the Fabric SDK's `observation` package for evidence and `review` for offline planning and verification. The two supported changes are adding a missing VLAN/VNI mapping and adding an address to an existing anycast SVI. Each requires a standard leaf and a target leaf in the same fabric. Inventory names must match the observed hostnames. Management addresses must be distinct and match the configuration when present. The SDK cannot compare ACL rules and their dependencies, so `svi_acl` remains unavailable with reason `acl_verification_unsupported`.

A preview accepts optional `requiredPorts` in addition to interfaces carrying the VLAN, its SVI and relevant aggregate members. Every requested port must have a verified binding on each target. Each `targets[].assuranceScope` freezes the source and target identities, membership generations and applicable bindings and policy. The change's `reviewDigest` covers the request, ordered target scopes and digests of the format 2 review documents.

The worker checks all targets before the first write and rechecks each target immediately before its write. Inspect configuration readback (`verified`), runtime health (`runtimeResult`) and required Netdisco and Zabbix evidence (`businessResult`) separately. Business samples must postdate readback. A result of `not_required` means the scope has no required business observations. If a change stops, inspect its checks and record the disposition. A review leaves the original outcome and any quarantine in place. If a target failed after successful configuration readback, review the change before creating a fresh preview on that fabric and VNI.

A membership's `generation` changes on reassignment or transfer of `execution_owner`. Only manual members explicitly assigned to `motor` can receive a Fabric change. Device contact information has no bearing on this grant. Collection targets retain `memberGeneration` and `identityGeneration`. After migration 42, assign ownership, collect fresh evidence and create a new preview with a new request key. Older plans remain readable in change history. An incompatible document in a queued batch stops the entire batch before any device write.

Review format 3 binds the region, VNI, local target VLAN and VRF to the target checks. An IP in a different VRF cannot prove service health. Diagnosis supports `vlan` and `vrf` selectors for endpoint and segment queries. Each location reports the source collection and latest attempt per contributing dimension in `observations`. A write intent immediately invalidates earlier readings for that target. Recovery schedules a full read if a narrower collection prevented refresh. A session-close failure still quarantines the device even after successful readback.

| Area | New | Status |
|---|---|---|
| Fabrics | `GET/POST fabrics`, `GET/PUT/DELETE fabrics/:id` (settings are part of PUT), `fabrics/:id/{nodes,segments,vpc-groups,findings,assessments}` | done |
| Membership | `fabrics/rules` (+PUT, `rules/preview`), `fabrics/members`, `PUT fabrics/members/:deviceId` | done |
| Endpoints | `fabrics/endpoints` | done |
| Collection | `fabrics/:id/collections` (+POST), `fabrics/collections/:collectionId` → task `fabric:collect`, periodic `fabric:schedule` | done |
| Change | `fabrics/:id/change-candidates`, `fabrics/:id/changes` (+POST preview), `fabrics/changes/:changeId` (+PUT `/approval`, POST `/execute` and `/cancel`) → task `fabric:change`, periodic `fabric:recover` | done |
| Change evidence | `GET fabrics/changes/:changeId/checks` requires `network:fabric:query` | done |
| Review of a failed or uncertain change | `POST fabrics/changes/:changeId/reviews` with a reason requires `network:fabric:approve` | done |

## Wireless (wireless) — phase 6

Prefix `wireless`. Keys `network:wireless:{list,query,collect,edit,import,export}`. The Wireless SDK supplies the H3C controller decoder. Collections for other platforms report `unsupported_platform` and preserve earlier observations. Targeted AP LLDP verifies the selected AP prompt before reading neighbors and the controller prompt on return. It reports the advertised name, chassis and port through the NetOps probe. New observations leave the remote management address, radio administrative state, and BSS state and client count unknown where the SDK omits them.

| Area | New | Status |
|---|---|---|
| Controllers | `wireless/controllers`, `wireless/controllers/:id`, `wireless/controllers/:id/analysis` | done |
| Resources | `wireless/controllers/:id/{access-points,radios,bsses,clients}`, `wireless/clients`, `wireless/clients/:id`, `wireless/access-points/:id` | done |
| Metadata | `PUT wireless/access-points/:id/management`, `PUT wireless/access-points/:id/neighbor`, `POST wireless/imports/{preview,commit}` | done |
| Collection | `wireless/controllers/:id/collections` (+POST, `/:collectionId`) → tasks `wireless:collect`, periodic `wireless:schedule`, `wireless:recover` | done |
| Export | `wireless/controllers/:id/exports/:kind` (aps, radios, bsses, clients; CSV) | done |
| Lookups | `wireless/groups`, `wireless/switches` | done |

Controller lists return `accessPoints`, `onlineAccessPoints`, `clients`, `lastCollection`, `apCoverage` and `clientCoverage`. Client locations include the observation time and coverage for that controller. The H3C unblock operation rechecks identity, current observation, connection and blacklist through its approved deployment. Disconnect and block produce manual review instructions.

## Background work

| Legacy worker | New |
|---|---|
| port diagnosis | task `assurance:assess`, periodic `assurance:recover` |
| inventory sync worker (DB claim) | task `device:sync`, unique per process |
| delivery runner (DB claim + device lease) | task `deploy:target` on queue `critical` |
| firewall offline worker, collection worker | tasks `firemon:{import,collect,analyze,design,lifecycle}`, periodic `firemon:discover` and `firemon:recover` |
| fabric worker (schedule + collection + change) | tasks `fabric:{collect,change}`, periodic `fabric:{schedule,recover}` |
| wireless worker | task `wireless:collect`, periodic `wireless:{schedule,recover}` |
| cron scheduler with DB leader lease | asynq scheduler with `PeriodicTaskConfigProvider` over `job` |
| per-module lease sweeps | periodic task `access:sweep` |
| Redis-stream audit queue | synchronous insert (operation log) or task `audit:write` |


Detailed operator workflows, failure evidence, acceptance criteria and hardware verification scope are in [网络运维五域审查](netops-operations-review.md).

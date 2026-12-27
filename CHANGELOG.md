# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.7.0] - 2026-12-26

### Changed

- Apply migration 42 with the API and workers stopped. Existing Fabric
  memberships start with `execution_owner` set to `unassigned`. Explicitly
  assign each Motor target to `motor`, collect fresh evidence, then create
  and independently approve a new preview. A transfer invalidates approvals
  even when ownership returns to Motor. See the [upgrade guide](docs/assurance.md).
- Use Fabric review format 3 and include the reviewed segment in assurance
  checks. Endpoint queries and port bindings accept a VRF. Overlapping IPs
  without enough evidence remain ambiguous.
- Move device sessions to NetOps v2. Verify the selected AP prompt on entry
  and the controller prompt on exit. Firemon now uses model 20. New snapshots
  identify their parser as `firemon/model20`. Recollect configurations or
  reimport archived source, then rebuild plans and obtain fresh approvals.

### Fixed

- Invalidate pre-change evidence when recording write intent. Persist pending
  refreshes across worker restarts and report observation sources per dimension.
- Retain verified readback and business results when closing a session fails.
  Keep the device quarantined until an operator reconciles the uncertain outcome.

## [0.6.1] - 2026-12-26

- Set the module baseline to Go 1.27.0 and test with the latest Go 1.27 patch release.

## [0.6.0] - 2026-12-26

### Fixed

- Test Firemon snapshot compatibility against the linked model version. The
  early console label remains valid only for model 16. Newer models must
  reparse archived input before using it as current evidence.
- Upgrade to Firemon v0.28.2 (model 19). Recollect or reimport archived source before relying on model 16 snapshots. Rebuild plans and approvals before applying changes.

## [0.5.0] - 2026-12-26

- Correlate endpoint locations and port bindings across Fabric, Netdisco and Zabbix.
- Require fresh scoped evidence at Fabric write intent and after readback. Record configuration, runtime and business outcomes separately. Stop a batch on inconclusive evidence.
- Protect generic deployment against inventory and connection drift. Preserve zero samples and report missing or incomplete circuit traffic.
- Apply migrations 37–41 and refresh collections before approving new plans. See [migration guidance](docs/assurance.md).

## [0.4.0] - 2026-12-26

- Use the shared connector for script execution and refresh wireless identity checks. Preserve the independent approval boundary in Motor.

### Changed

- Fabric uses the SDK's offline observation and review APIs. Previous plan
  documents require fresh collection, a new preview and independent approval.
  The worker rejects a batch containing any incompatible target before writing.

- Limit Firemon deployments on PAN-OS to live assessment when the worker
  cannot prove ownership of both the configuration and commit locks.
  The target fails with `precondition_failed` before Motor records write
  intent or sends a change. Candidate platforms accept only driver-recognised read
  commands in raw scripts. Readback also checks the driver before sending.

## [0.3.1] - 2026-12-25

- Use `netops/set/ipset` for Firemon network fields. Each field accepts a single address, CIDR or full range. Reject scoped addresses and comma lists before building a protected network.
- Require Go 1.27.5 in the module and container builds. Update golang.org/x/net to v0.64.0 for GO-2026-7051.

## [0.3.0] - 2026-12-08

### Added

- Serve published navigation, SMTP password recovery, and independently approved change orders for the streamlined Motor console.
- Expose archived native configuration, snapshot references, collection schedules, ownership routes, and time-limited risk exceptions.
- Bind each change to its reviewed row, snapshot and plan. Preserve separate receipts for approval, return, retry and reconciliation.

### Changed

- Use FireMon v0.24.0 model 16. Recognise model 16 snapshots from the pre-release console. Older snapshots retain their native evidence and original observation time when the same configuration is republished.
- Apply migrations 29–36 and run `motor seed` to synchronise permission keys. Install the matching motor-ui v0.3.0 frontend.

## [0.2.0] - 2026-12-06

### Changed

- Use `firemon` for the module, API routes, permissions, task and activity
  kinds, device classification, and configuration. Migration 28 preserves
  existing data and grants under the new names.

### Removed

- The firewall cluster `failover` field. Operators confirm the active member
  through the switchover endpoint.
- Unused stored firewall design inputs. Drafts derive their inputs from the
  current snapshots and the saved request version.

## [0.1.1] - 2026-12-06

### Changed

- Update direct and indirect Go dependencies, including Fabric, Firemon,
  NetOps, Wireless, Net Connector, and Expect.
- Use Firemon's current inventory roles and NAT model for firewall analysis and
  object browsing. Re-import or collect older firewall snapshots before using
  them for analysis, change design, or lifecycle review.
- Verify H3C wireless blacklist readbacks using the complete controller reply.

## [0.1.0] - 2026-12-01

### Changed

- Use the published Fabric, Wireless, NetOps and Net Connector SDKs for
  network operations. Update Firemon to use the same NetOps parser.

### Added

- Project skeleton: configuration, PostgreSQL with goose migrations, Redis,
  asynq worker, structured logging, health, readiness and metrics endpoints.
- Sign-in with captcha and throttling, token refresh, sign-out that revokes
  every token, and `GET /api/v1/me` with roles and permission keys.
- Permission keys enforced through Casbin; `motor seed` synchronises the
  permission tree and creates the admin role and account.
- Users, roles, departments, posts and the permission tree; profile,
  password change and avatar; TOTP multi-factor authentication with
  recovery codes.
- Dictionaries, settings, login and operation audit trail, host monitor and
  route catalogue.
- Scheduled jobs (HTTP or builtin) on the asynq periodic task manager, with
  stored run history.
- Device inventory synchronised from Netdisco with operator-owned fields,
  name-based classification and marker-based groups; CSV export.
- Circuits with A/Z ends, Zabbix bindings and traffic; CSV export.
- Device access: connection profiles inferred from inventory, credentials
  per profile, device leases with quarantine and the periodic lease sweep.
- Diagnostics (ping, mtr, traceroute, nexttrace, iperf3) with output stored
  per run, per-user rate limit and cross-replica cancellation.
- Configuration deployment: drafts, schedules, idempotent creation, per-target
  tasks with durable write intent and receipts, quarantine on uncertain
  outcomes, safe retry and cancellation.
- Wireless controllers (go-wireless): read-only collection of APs, radios,
  BSSes and clients with per-dimension coverage, health analysis, AP
  metadata import and export.
- VXLAN/EVPN fabrics (go-vxlan): membership rules, scheduled collection under
  a fabric lock, assessment findings, segment and vPC views, endpoint search,
  and previewed incremental changes executed with the deploy safety model.
- Firewalls (firemon): domains and instances, SSH capture and offline import
  into snapshots, object browsing with references, policy analysis across a
  domain, and change drafts for review.
- Physical firewall inventory and HA policy contexts, with operator-confirmed
  representative members and independent evidence for each snapshot.
- Target receipts and device quarantine releases record which operation was
  verified. Partial wireless and fabric observations retain their coverage.

[Unreleased]: https://github.com/gatework/motor/compare/v0.7.0...HEAD
[0.7.0]: https://github.com/gatework/motor/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/gatework/motor/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/gatework/motor/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/gatework/motor/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/gatework/motor/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/gatework/motor/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/gatework/motor/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/gatework/motor/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/gatework/motor/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/gatework/motor/releases/tag/v0.1.0

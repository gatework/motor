# Glossary

## Device access

**Device lease**:
Exclusive, time-limited permission for one piece of work to open sessions to
one device. A device has at most one lease at a time, whichever module holds
it. Stored in `device_lease`; owned by package `access`.
_Avoid_: device lock, reservation, claim

**Quarantine**:
The state of a device lease whose session outcome is unknown, so the device
may still hold an unconfirmed change. A quarantined device takes no new work
until an operator verifies and releases that specific occurrence. The release
receipt retains the lease holder, original cause, operator, reason and time.
_Avoid_: blocked, frozen, stuck lease

**Fabric lock**:
Exclusive permission to coordinate work on one fabric as a whole. It guards no
device session, so it expires rather than being quarantined. Stored in
`fabric_lock`, never in `device_lease`.
_Avoid_: coordinator lease, negative lease

**Lease sweep**:
The periodic task (`access:sweep`) that turns every expired device lease into
a quarantine and drops every expired fabric lock.

**Connection profile**:
How motor reaches a device: net-connector platform, protocol (SSH or Telnet)
and port, inferred from inventory and optionally overridden per device.

## Work

**Task**:
An asynq message that asks a worker to process one PostgreSQL row by ID.
The row, not the task, records state and outcome.

**Claim**:
The conditional update that moves a row from `queued` to `running` at the
start of a task handler. A handler that loses the claim does nothing, which
makes redelivered tasks harmless.
_Avoid_: lease (for rows)

**Deployment**:
An operator-approved request to push configuration to one or more devices. It
has one **target** per device; each target records **receipts**, the
per-command evidence of what the device answered.
_Avoid_: delivery, order, work order

## Inventory

**Device**:
A network element in the inventory. Netdisco owns discovered fields; operators
own manual fields such as group and remarks.

**Device identity generation**:
A revision of the physical device at a management address. Routine syncs and
operator edits retain it. Confirming an observed serial after a conflict
advances the generation, invalidates prior approvals and returns the device
to pending status. The confirmation retains both serials, operator, reason
and time.

**Device identity conflict**:
A different known serial was discovered at an existing management address.
The approved inventory remains visible with the latest candidate serial.
Access stays blocked until an operator verifies that candidate. An empty
candidate cannot be confirmed.

**Device group**:
An operator-defined folder of devices. A group's marker assigns newly
discovered devices automatically.

**Circuit**:
A leased line between an A end and a Z end, each bound to a Zabbix host and
its traffic items.

## Wireless

**Wireless controller**:
An inventory device of type `wireless_controller` that manages access points.
Collections read the controller. A supported H3C client unblock goes through
an independently approved deployment with evidence before and after execution.
_Avoid_: AC (in code), WLC (except in device names)

**Collection**:
One read-only read of a wireless controller, stored in `wireless_collections`
and run as the task `wireless:collect` under a device lease. It reports one
outcome per **dimension** (`access_points`, `radios`, `bsses`, `clients`,
`lldp`).
_Avoid_: sync, scan, poll

**Coverage**:
The latest outcome of one dimension of a controller and when it was last
complete. Only a complete observation replaces stored facts; analysis treats
incomplete or stale coverage as unknown, never healthy.

## Fabric

**Execution owner** (`execution_owner`):
The controller explicitly granted writes for one fabric assignment and device
identity. Values are `motor`, `cli` and `unassigned`. Inventory's `owner` remains
the human contact. Only an explicit Motor grant allows Motor to write.

**Observation invalidation**:
The durable cutoff set with a target's write intent. Older readings remain
in history while a fresh collection of that target is pending.

**Fabric**:
A VXLAN/EVPN fabric of Cisco NX-OS leaves, borders and spines, normally one
per site. Operators create fabrics; roles come from the inventory
classification (`leaf_switch`, `border_switch`, `spine_switch`).

**Membership rule**:
A case-insensitive name pattern that assigns fabric-role devices to a fabric.
Rules are saved as one versioned set; a device matched by two fabrics is a
conflict and joins neither. An operator may pin a device manually.
_Avoid_: grouping rule (device groups have markers)

**Observation**:
The latest usable evidence of one collection dimension of one device. A
failed attempt never erases it; evidence whose last attempt failed or that
is older than twice its interval cannot vouch for the present.
_Avoid_: snapshot (a Fabric snapshot holds the data read during one collection)

**Assessment**:
The result of Fabric checks over a fabric's observations. History keeps
only distinct results. An assessment is complete when every required check
ran with usable evidence from all relevant members.

**Fabric change**:
An additive repair derived from a standard leaf for one or more target leaves.
The supported kinds are `svi_gateway_add` and `vlan_vni_add`. Each target has
its own immutable review document. Motor records write intent and command
receipts, quarantines a device on an uncertain outcome and stops at the first
unsuccessful target. The API reports `svi_acl` as unavailable.
_Avoid_: delivery, work order

## Firemon

**Firemon**:
The network-operations module for firewall inventory, collection, policy analysis
and design. Inventory uses the code `firemon` for the appliance's type and role.

**Firewall appliance**:
A physical inventory device discovered, managed, ignored or retired by an
operator. Offboarding archives its instances and keeps their evidence.

**Policy context**:
One logical policy namespace (such as a Palo Alto virtual system) of a
firewall cluster, or one offline source. It owns its domain, protected
zones, protected networks and zone bindings across member changes.

**Firewall instance**:
One member's evidence for a policy context, or the evidence of an offline
source. Snapshots and historical analysis references retain the instance ID.

**Domain**:
A set of policy contexts whose address spaces an analysis can traverse.
One cluster can supply contexts to multiple domains.

**Snapshot**:
One parsed configuration of an instance, stored as a file named by its
revision under the snapshot directory and projected into PostgreSQL for
browsing. The latest observation may be incomplete. Only a usable complete
snapshot can become the basis of an analysis or a deployment.

**Analysis**:
The evaluation of a saved access request against a domain's current
snapshots, producing a verdict per request row.

**Draft**:
Policy changes designed from an analysis's gaps. A verified target can be
submitted for independent deployment approval and checked again at execution.

**Zone binding**:
An operator-supplied association of address ranges with a security zone on
a policy context. Applied alongside the networks inferred from a member's snapshot.

**Convergence**:
A review of one snapshot for redundant or risky configuration. A cleanup plan
covers explicitly selected safe findings and is rendered only after Firemon
verifies policy equivalence.

**Migration**:
Translation of one snapshot into another vendor's configuration, with explicit
name mappings and per-item fidelity. The result is prepared for offline review.

**Firewall cluster**:
A standalone appliance or HA group. An operator confirms its representative
for queries, designs and deployments. Device-reported roles are observations.
A member with conflicting or missing HA evidence cannot receive a change.

## Account recovery

**Password recovery request** is a time-limited request to reset the password
of an active account through its registered mailbox. Its link is valid for
one password change. The worker sends the link and PostgreSQL holds its digest.

## 联合诊断与变更复核

- **端口绑定** 将设备身份代次和规范接口名关联到 Netdisco 端口、可选端点和 Zabbix 主机与监控项。自动匹配必须唯一，冲突须人工处理。
- **联合诊断** 是按请求保存的只读观测，关联端点、专线、接口、Fabric 网段和监控。历史诊断不能充当执行时的实时证据。
- **影响范围** 由目标设备本地 VLAN、承载端口和聚合成员确定。命中的绑定和专线监控成为必需证据，随计划冻结。
- **业务复核** 在配置回读后验证运行态和必需外部证据。结果未知或退化时停止整批，保留已验证的配置结论，人工复核后剩余目标必须重新规划和审批。

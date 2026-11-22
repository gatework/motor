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
until an operator releases it through the API.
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

**Device group**:
An operator-defined folder of devices. A group's marker assigns newly
discovered devices automatically.

**Circuit**:
A leased line between an A end and a Z end, each bound to a Zabbix host and
its traffic items.

## Wireless

**Wireless controller**:
An inventory device of type `wireless_controller` that manages access points.
motor reads it; it never writes to it.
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
An increment (`svi_gateway_add`, `vlan_vni_add`, `svi_acl`) copied from a
standard leaf to target leaves, each target bound to an immutable Fabric
execution plan. Executed like a deployment: write intent, receipts, uncertain
outcome quarantines the device; the first target that fails stops the rest.
_Avoid_: delivery, work order

## Firewall

**Firewall instance**:
One firewall as motor analyses it: an inventory device (or an offline-only
entry) with its vendor, protected zones and networks, in one **domain**.

**Domain**:
A set of firewall instances that traffic can cross; analyses run over the
current snapshots of one domain.

**Snapshot**:
One parsed configuration of an instance, stored as a file named by its
revision under the snapshot directory and projected into PostgreSQL for
browsing. Only a complete parse or a live capture becomes current.

**Analysis**:
The evaluation of a saved access request against a domain's current
snapshots, producing a verdict per request row.

**Draft**:
Policy changes designed from an analysis's gaps, for review. motor never
pushes a draft to a device.

**Zone binding**:
An operator-supplied association of address ranges with a security zone on
a firewall instance. Applied alongside the networks inferred from its snapshot.

**Convergence**:
A review of one snapshot for redundant or risky configuration. A cleanup plan
covers explicitly selected safe findings and is rendered only after Firemon
verifies policy equivalence.

**Migration**:
Translation of one snapshot into another vendor's configuration, with explicit
name mappings and per-item fidelity. The result is prepared for offline review.

**Firewall cluster**:
An HA group whose active instance represents the group in policy queries
and designs. Each physical member retains its own configuration snapshots.

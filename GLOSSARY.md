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

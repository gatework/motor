-- +goose Up
-- device_connections overrides how motor reaches a device. Without a row
-- the profile is inferred from inventory and the protocol defaults to SSH.
CREATE TABLE device_connections (
    device_id  bigint PRIMARY KEY REFERENCES devices (id) ON DELETE CASCADE,
    profile    text        NOT NULL DEFAULT '',
    protocol   text        NOT NULL DEFAULT 'ssh' CHECK (protocol IN ('ssh', 'telnet')),
    port       integer     NOT NULL DEFAULT 0 CHECK (port BETWEEN 0 AND 65535),
    version    bigint      NOT NULL DEFAULT 1,
    updated_by bigint,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- device_leases holds at most one lease per device across every module.
-- A quarantined lease never expires; an operator releases it.
CREATE TABLE device_leases (
    device_id   bigint PRIMARY KEY REFERENCES devices (id) ON DELETE CASCADE,
    holder      text        NOT NULL,
    state       text        NOT NULL DEFAULT 'held' CHECK (state IN ('held', 'quarantined')),
    reason      text        NOT NULL DEFAULT '',
    acquired_at timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL
);
CREATE INDEX device_leases_expires_at_idx ON device_leases (expires_at) WHERE state = 'held';

-- fabric_locks coordinates work on one fabric as a whole. It guards no
-- device session, so an expired lock is simply dropped.
CREATE TABLE fabric_locks (
    fabric_id   bigint PRIMARY KEY,
    holder      text        NOT NULL,
    acquired_at timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL
);

-- +goose Down
DROP TABLE fabric_locks;
DROP TABLE device_leases;
DROP TABLE device_connections;

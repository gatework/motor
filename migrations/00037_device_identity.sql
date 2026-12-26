-- +goose Up
ALTER TABLE devices
    ADD COLUMN identity_generation bigint NOT NULL DEFAULT 1 CHECK (identity_generation > 0),
    ADD COLUMN identity_conflict boolean NOT NULL DEFAULT false,
    ADD COLUMN pending_serial text NOT NULL DEFAULT '',
    ADD CONSTRAINT devices_pending_serial_check CHECK (identity_conflict OR pending_serial = '');

CREATE TABLE device_identity_confirmations (
    device_id bigint NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
    generation bigint NOT NULL CHECK (generation > 0),
    ip inet NOT NULL,
    previous_serial text NOT NULL,
    accepted_serial text NOT NULL CHECK (btrim(accepted_serial) <> ''),
    confirmed_by bigint NOT NULL,
    reason text NOT NULL CHECK (btrim(reason) <> ''),
    confirmed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id, generation)
);

-- +goose Down
DROP TABLE device_identity_confirmations;
ALTER TABLE devices DROP CONSTRAINT devices_pending_serial_check,
    DROP COLUMN pending_serial, DROP COLUMN identity_conflict, DROP COLUMN identity_generation;

-- +goose Up
CREATE TABLE firemon_collection_schedules (
    instance_id bigint PRIMARY KEY REFERENCES firemon_instances(id) ON DELETE CASCADE,
    version bigint NOT NULL CHECK (version > 0),
    enabled boolean NOT NULL,
    frequency text NOT NULL CHECK (frequency IN ('daily','hourly')),
    time_of_day text NOT NULL CHECK (time_of_day ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$'),
    interval_hours integer NOT NULL CHECK (interval_hours BETWEEN 1 AND 24),
    updated_by bigint NOT NULL REFERENCES users(id),
    next_run_at timestamptz,
    last_run_at timestamptz,
    CHECK (enabled = (next_run_at IS NOT NULL))
);
CREATE INDEX firemon_collection_schedules_due ON firemon_collection_schedules(next_run_at) WHERE enabled;
ALTER TABLE firemon_imports ADD COLUMN expected_snapshot_id bigint CHECK (expected_snapshot_id >= 0);
ALTER TABLE firemon_collections ADD COLUMN batch_key text NOT NULL DEFAULT '', ADD COLUMN retry_of bigint REFERENCES firemon_collections(id), ADD COLUMN attempt integer NOT NULL DEFAULT 1 CHECK (attempt > 0);
-- +goose Down
ALTER TABLE firemon_collections DROP COLUMN batch_key, DROP COLUMN retry_of, DROP COLUMN attempt;
ALTER TABLE firemon_imports DROP COLUMN expected_snapshot_id;
DROP TABLE firemon_collection_schedules;

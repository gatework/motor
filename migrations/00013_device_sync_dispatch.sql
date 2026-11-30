-- +goose Up
ALTER TABLE device_sync ADD COLUMN run_id bigint NOT NULL DEFAULT 0;
UPDATE device_sync SET run_id = 1 WHERE status <> 'idle';

-- +goose Down
ALTER TABLE device_sync DROP COLUMN run_id;

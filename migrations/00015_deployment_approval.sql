-- +goose Up
ALTER TABLE deployments
    ADD COLUMN approved_by bigint,
    ADD COLUMN window_start timestamptz,
    ADD COLUMN window_end timestamptz,
    ADD CONSTRAINT deployment_approval_window CHECK (
        (approved_by IS NULL AND window_start IS NULL AND window_end IS NULL)
        OR (approved_by IS NOT NULL AND approved_by <> created_by AND
            window_start IS NOT NULL AND window_end IS NOT NULL AND window_end > window_start)
    );

-- +goose Down
ALTER TABLE deployments DROP CONSTRAINT deployment_approval_window,
    DROP COLUMN window_end, DROP COLUMN window_start, DROP COLUMN approved_by;

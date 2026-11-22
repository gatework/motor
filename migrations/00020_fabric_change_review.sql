-- +goose Up
ALTER TABLE fabric_changes ADD COLUMN approved_by bigint, ADD COLUMN window_start timestamptz,
    ADD COLUMN window_end timestamptz, ADD CONSTRAINT fabric_change_approval CHECK
        ((approved_by IS NULL AND window_start IS NULL AND window_end IS NULL) OR
         (approved_by IS NOT NULL AND approved_by <> created_by AND window_start IS NOT NULL AND window_end IS NOT NULL AND window_start < window_end));
-- +goose Down
ALTER TABLE fabric_changes DROP CONSTRAINT fabric_change_approval, DROP COLUMN window_end,
    DROP COLUMN window_start, DROP COLUMN approved_by;

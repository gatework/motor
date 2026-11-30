-- +goose Up
-- Empty on legacy observations; a complete controller serial read establishes the source.
ALTER TABLE wireless_coverage ADD COLUMN controller_serial_digest text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE wireless_coverage DROP COLUMN controller_serial_digest;

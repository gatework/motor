-- +goose Up
ALTER TABLE firemon_objects ADD COLUMN evidence jsonb;

-- +goose Down
ALTER TABLE firemon_objects DROP COLUMN evidence;

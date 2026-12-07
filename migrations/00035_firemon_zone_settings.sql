-- +goose Up
ALTER TABLE firemon_policy_contexts ADD COLUMN zone_notes jsonb NOT NULL DEFAULT '{}', ADD COLUMN explicit_protection boolean NOT NULL DEFAULT false;
ALTER TABLE firemon_instances ADD COLUMN zone_notes jsonb NOT NULL DEFAULT '{}', ADD COLUMN explicit_protection boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE firemon_instances DROP COLUMN zone_notes, DROP COLUMN explicit_protection;
ALTER TABLE firemon_policy_contexts DROP COLUMN zone_notes, DROP COLUMN explicit_protection;

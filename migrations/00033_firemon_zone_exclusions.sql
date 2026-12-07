-- +goose Up
ALTER TABLE firemon_domains ADD COLUMN ignored_ownership_routes text[] NOT NULL DEFAULT '{}';
ALTER TABLE firemon_policy_contexts ADD COLUMN zone_exclusions jsonb NOT NULL DEFAULT '{}';
ALTER TABLE firemon_instances ADD COLUMN zone_exclusions jsonb NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE firemon_instances DROP COLUMN zone_exclusions;
ALTER TABLE firemon_policy_contexts DROP COLUMN zone_exclusions;
ALTER TABLE firemon_domains DROP COLUMN ignored_ownership_routes;

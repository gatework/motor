-- +goose Up
ALTER TABLE deployment_targets ADD COLUMN identity_snapshot jsonb;
ALTER TABLE fabric_changes ADD COLUMN review_digest text NOT NULL DEFAULT '';
ALTER TABLE fabric_change_targets
 ADD COLUMN assurance_scope jsonb,
 ADD COLUMN runtime_result text NOT NULL DEFAULT 'not_checked',
 ADD COLUMN business_result text NOT NULL DEFAULT 'not_checked';
-- +goose Down
ALTER TABLE fabric_change_targets DROP COLUMN business_result, DROP COLUMN runtime_result, DROP COLUMN assurance_scope;
ALTER TABLE fabric_changes DROP COLUMN review_digest;
ALTER TABLE deployment_targets DROP COLUMN identity_snapshot;

-- +goose Up
ALTER TABLE deployment_receipts ADD COLUMN write_unconfirmed boolean NOT NULL DEFAULT false;
ALTER TABLE fabric_change_receipts ADD COLUMN write_unconfirmed boolean NOT NULL DEFAULT false;
ALTER TABLE fabric_collection_targets ADD COLUMN capacity jsonb;
ALTER TABLE wireless_clients ADD COLUMN link_quality jsonb;

-- +goose Down
ALTER TABLE deployment_receipts DROP COLUMN write_unconfirmed;
ALTER TABLE fabric_change_receipts DROP COLUMN write_unconfirmed;
ALTER TABLE wireless_clients DROP COLUMN link_quality;
ALTER TABLE fabric_collection_targets DROP COLUMN capacity;

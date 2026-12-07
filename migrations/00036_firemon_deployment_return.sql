-- +goose Up
ALTER TABLE deployments DROP CONSTRAINT deployments_status_check,
    ADD CONSTRAINT deployments_status_check CHECK (status IN ('draft','scheduled','queued','running','succeeded','partially_failed','failed','uncertain','cancelled','returned')),
    ADD COLUMN source_order_id bigint REFERENCES deployments(id);

-- +goose Down
UPDATE deployments SET status = 'cancelled' WHERE status = 'returned';
ALTER TABLE deployments DROP COLUMN source_order_id, DROP CONSTRAINT deployments_status_check,
    ADD CONSTRAINT deployments_status_check CHECK (status IN ('draft','scheduled','queued','running','succeeded','partially_failed','failed','uncertain','cancelled'));

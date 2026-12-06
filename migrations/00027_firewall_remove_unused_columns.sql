-- +goose Up
ALTER TABLE firewall_clusters DROP COLUMN failover;
ALTER TABLE firewall_analyses DROP COLUMN design_inputs;

-- +goose Down
ALTER TABLE firewall_analyses ADD COLUMN design_inputs jsonb;
ALTER TABLE firewall_clusters
    ADD COLUMN failover text NOT NULL DEFAULT 'manual',
    ADD CONSTRAINT firewall_clusters_failover_check CHECK (failover IN ('follow', 'manual')),
    ADD CONSTRAINT firewall_clusters_manual CHECK (failover = 'manual');

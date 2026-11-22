-- +goose Up
ALTER TABLE firewall_instances
    ADD COLUMN cluster text NOT NULL DEFAULT '',
    ADD COLUMN cluster_role text NOT NULL DEFAULT '' CHECK (cluster_role IN ('', 'active', 'backup')),
    ADD CONSTRAINT firewall_instance_cluster_role_check CHECK (cluster <> '' OR cluster_role = '');
CREATE UNIQUE INDEX firewall_cluster_active_idx ON firewall_instances (domain_id, cluster)
    WHERE cluster_role = 'active';

-- +goose Down
DROP INDEX firewall_cluster_active_idx;
ALTER TABLE firewall_instances DROP CONSTRAINT firewall_instance_cluster_role_check, DROP COLUMN cluster_role, DROP COLUMN cluster;

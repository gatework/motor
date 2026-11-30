-- +goose Up
ALTER TABLE deployment_targets ADD COLUMN managed jsonb;
ALTER TABLE deployments DROP CONSTRAINT deployment_template_risk,
    ADD CONSTRAINT deployment_template_risk CHECK (
        (template_id IN ('','firewall-policy','wireless-client') AND risk = 'high') OR
        (template_id = 'inspect-version' AND risk = 'standard') OR
        (template_id = 'ensure-vlan' AND risk = 'normal')
    );
-- +goose Down
ALTER TABLE deployments DROP CONSTRAINT deployment_template_risk,
    ADD CONSTRAINT deployment_template_risk CHECK (
        (template_id = '' AND risk = 'high') OR
        (template_id = 'inspect-version' AND risk = 'standard') OR
        (template_id = 'ensure-vlan' AND risk = 'normal')
    );
ALTER TABLE deployment_targets DROP COLUMN managed;

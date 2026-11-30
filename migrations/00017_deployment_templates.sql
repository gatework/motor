-- +goose Up
ALTER TABLE deployments DROP CONSTRAINT deployment_approval_window,
    ADD COLUMN template_id text NOT NULL DEFAULT '',
    ADD COLUMN risk text NOT NULL DEFAULT 'high',
    ADD CONSTRAINT deployment_template_risk CHECK (
        (template_id = '' AND risk = 'high') OR
        (template_id = 'inspect-version' AND risk = 'standard') OR
        (template_id = 'ensure-vlan' AND risk = 'normal')
    ),
    ADD CONSTRAINT deployment_approval_window CHECK (
        (approved_by IS NULL AND window_start IS NULL AND window_end IS NULL) OR
        (approved_by IS NOT NULL AND approved_by <> created_by AND
         ((risk = 'normal' AND window_start IS NULL AND window_end IS NULL) OR
          (window_start IS NOT NULL AND window_end IS NOT NULL AND window_end > window_start)))
    );

-- +goose Down
ALTER TABLE deployments DROP CONSTRAINT deployment_approval_window,
    DROP CONSTRAINT deployment_template_risk, DROP COLUMN template_id, DROP COLUMN risk;
UPDATE deployments SET approved_by = NULL WHERE window_start IS NULL;
ALTER TABLE deployments ADD CONSTRAINT deployment_approval_window CHECK (
    (approved_by IS NULL AND window_start IS NULL AND window_end IS NULL) OR
    (approved_by IS NOT NULL AND approved_by <> created_by AND window_start IS NOT NULL AND window_end IS NOT NULL AND window_end > window_start)
);

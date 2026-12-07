-- +goose Up
ALTER TABLE firemon_lifecycle_jobs DROP CONSTRAINT firemon_lifecycle_jobs_kind_check;
ALTER TABLE firemon_lifecycle_jobs ADD CONSTRAINT firemon_lifecycle_jobs_kind_check
    CHECK (kind IN ('convergence', 'cleanup', 'migration', 'risk'));

CREATE TABLE firemon_risk_settings (
    instance_id bigint PRIMARY KEY REFERENCES firemon_instances(id),
    version bigint NOT NULL CHECK (version > 0),
    definition jsonb NOT NULL,
    updated_by bigint NOT NULL,
    updated_at timestamptz NOT NULL
);

CREATE TABLE firemon_risk_exceptions (
    id bigserial PRIMARY KEY,
    snapshot_id bigint NOT NULL REFERENCES firemon_snapshots(id),
    review_id bigint NOT NULL REFERENCES firemon_lifecycle_jobs(id),
    control_id text NOT NULL,
    control_version bigint NOT NULL,
    rule_id text NOT NULL,
    fingerprint text NOT NULL,
    title text NOT NULL,
    owner text NOT NULL,
    reason text NOT NULL,
    scope jsonb NOT NULL,
    starts_at timestamptz NOT NULL,
    ends_at timestamptz NOT NULL CHECK (ends_at > starts_at),
    revoked_at timestamptz,
    revoked_by bigint,
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by bigint NOT NULL,
    request_key uuid NOT NULL,
    payload_hash text NOT NULL,
    UNIQUE (created_by, request_key)
);
CREATE INDEX firemon_risk_exceptions_snapshot_idx ON firemon_risk_exceptions(snapshot_id, id);
CREATE INDEX firemon_lifecycle_risk_idx ON firemon_lifecycle_jobs(snapshot_id, id DESC) WHERE kind = 'risk';

-- +goose Down
DROP INDEX firemon_lifecycle_risk_idx;
DROP TABLE firemon_risk_exceptions;
DROP TABLE firemon_risk_settings;
DELETE FROM firemon_lifecycle_jobs WHERE kind = 'risk';
ALTER TABLE firemon_lifecycle_jobs DROP CONSTRAINT firemon_lifecycle_jobs_kind_check;
ALTER TABLE firemon_lifecycle_jobs ADD CONSTRAINT firemon_lifecycle_jobs_kind_check
    CHECK (kind IN ('convergence', 'cleanup', 'migration'));

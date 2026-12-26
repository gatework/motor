-- +goose Up
-- An assignment survives a rule refresh or a manual pin to the same fabric.
-- Moving away and back, even by deleting the row, starts a fresh assignment.
CREATE SEQUENCE fabric_member_generation_seq;
ALTER TABLE fabric_members
    ADD COLUMN generation bigint NOT NULL DEFAULT nextval('fabric_member_generation_seq') CHECK (generation > 0);
ALTER SEQUENCE fabric_member_generation_seq OWNED BY fabric_members.generation;

-- +goose StatementBegin
CREATE FUNCTION advance_fabric_member_generation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    NEW.generation := nextval('fabric_member_generation_seq');
    RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER fabric_member_reassigned BEFORE UPDATE OF fabric_id ON fabric_members
    FOR EACH ROW WHEN (OLD.fabric_id IS DISTINCT FROM NEW.fabric_id)
    EXECUTE FUNCTION advance_fabric_member_generation();

-- Zero denotes an unbound legacy row. Never infer a past device identity or
-- assignment from today's inventory. Recollect to publish scoped evidence.
ALTER TABLE fabric_collection_targets
    ADD COLUMN member_generation bigint NOT NULL DEFAULT 0,
    ADD COLUMN identity_generation bigint NOT NULL DEFAULT 0;
ALTER TABLE fabric_observations
    ADD COLUMN fabric_id bigint NOT NULL DEFAULT 0,
    ADD COLUMN member_generation bigint NOT NULL DEFAULT 0,
    ADD COLUMN identity_generation bigint NOT NULL DEFAULT 0,
    ADD COLUMN attempt_collection_id bigint REFERENCES fabric_collections (id) ON DELETE SET NULL;

-- Keep each batch independently of the latest-usable projection. A failed or
-- superseded read remains attributable to its original target and assignment.
CREATE TABLE fabric_observation_attempts (
    collection_id       bigint NOT NULL,
    device_id           bigint NOT NULL,
    dimension           text NOT NULL,
    fabric_id           bigint NOT NULL,
    member_generation   bigint NOT NULL,
    identity_generation bigint NOT NULL,
    status              text NOT NULL CHECK (status IN ('complete', 'partial', 'failed', 'unsupported', 'not_requested')),
    observation         jsonb NOT NULL,
    observed_at         timestamptz NOT NULL,
    recorded_at         timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (collection_id, device_id, dimension),
    FOREIGN KEY (collection_id, device_id) REFERENCES fabric_collection_targets (collection_id, device_id) ON DELETE CASCADE
);

-- +goose Down
-- Older binaries cannot validate these assignments. Preserve their payloads
-- as history but make a fresh inventory read mandatory after a rollback.
UPDATE fabric_observations SET status = 'failed', attempt_status = 'failed'
    WHERE member_generation > 0;
DROP TABLE fabric_observation_attempts;
ALTER TABLE fabric_observations DROP COLUMN attempt_collection_id,
    DROP COLUMN identity_generation, DROP COLUMN member_generation, DROP COLUMN fabric_id;
ALTER TABLE fabric_collection_targets DROP COLUMN identity_generation, DROP COLUMN member_generation;
DROP TRIGGER fabric_member_reassigned ON fabric_members;
DROP FUNCTION advance_fabric_member_generation();
ALTER TABLE fabric_members DROP COLUMN generation;

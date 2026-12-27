-- +goose Up
ALTER TABLE port_bindings ADD COLUMN vrf text NOT NULL DEFAULT ''
    CHECK (length(vrf) <= 128 AND (vrf = '' OR endpoint <> ''));

-- Nothing in the old roster establishes write ownership.
ALTER TABLE fabric_members
    ADD COLUMN execution_owner text NOT NULL DEFAULT 'unassigned'
        CHECK (execution_owner IN ('motor', 'cli', 'unassigned')),
    ADD COLUMN owner_identity_generation bigint NOT NULL DEFAULT 0,
    ADD CONSTRAINT fabric_member_owner_scope CHECK (
        (execution_owner = 'unassigned' AND owner_identity_generation = 0) OR
        (execution_owner <> 'unassigned' AND source = 'manual'
            AND fabric_id IS NOT NULL AND owner_identity_generation > 0));

-- A handoff and back must not make the old approval valid again.
DROP TRIGGER fabric_member_reassigned ON fabric_members;
CREATE TRIGGER fabric_member_reassigned
    BEFORE UPDATE OF fabric_id, execution_owner, owner_identity_generation ON fabric_members
    FOR EACH ROW WHEN (OLD.fabric_id IS DISTINCT FROM NEW.fabric_id
        OR OLD.execution_owner <> NEW.execution_owner
        OR OLD.owner_identity_generation <> NEW.owner_identity_generation)
    EXECUTE FUNCTION advance_fabric_member_generation();

-- Keep the cutoff after refresh. A failed dimension may retain pre-change facts.
CREATE TABLE fabric_refreshes (
    device_id bigint PRIMARY KEY REFERENCES fabric_members(device_id) ON DELETE CASCADE,
    fabric_id bigint NOT NULL REFERENCES fabrics(id) ON DELETE CASCADE,
    member_generation bigint NOT NULL,
    identity_generation bigint NOT NULL,
    invalidated_at timestamptz NOT NULL,
    pending boolean NOT NULL DEFAULT true
);
CREATE INDEX fabric_refreshes_pending_idx ON fabric_refreshes (fabric_id) WHERE pending;

-- +goose Down
-- A reader without VRF support must not execute an unqualified binding.
UPDATE port_bindings SET state = 'pending', version = version + 1 WHERE vrf <> '';
ALTER TABLE port_bindings DROP COLUMN vrf;
-- A downgraded worker cannot enforce the new owner or cutoff. Invalidate
-- executable revisions and live evidence before dropping that state.
UPDATE fabric_changes SET review_digest = '' WHERE status IN ('draft', 'queued');
-- A failed attempt alone would leave the old observation usable as partial.
UPDATE fabric_observations SET status = 'failed', attempt_status = 'failed'
    WHERE device_id IN (SELECT device_id FROM fabric_refreshes);
DROP TABLE fabric_refreshes;
DROP TRIGGER fabric_member_reassigned ON fabric_members;
CREATE TRIGGER fabric_member_reassigned BEFORE UPDATE OF fabric_id ON fabric_members
    FOR EACH ROW WHEN (OLD.fabric_id IS DISTINCT FROM NEW.fabric_id)
    EXECUTE FUNCTION advance_fabric_member_generation();
ALTER TABLE fabric_members DROP CONSTRAINT fabric_member_owner_scope,
    DROP COLUMN execution_owner, DROP COLUMN owner_identity_generation;

-- +goose Up
-- Rename the Firemon schema in place so foreign keys and evidence IDs stay intact.
-- Renaming a key constraint also renames its backing index.
-- +goose StatementBegin
DO $$
DECLARE
    entry record;
    schema_name text := current_schema();
BEGIN
    FOR entry IN
        SELECT rel.relname, con.conname
        FROM pg_constraint con JOIN pg_class rel ON rel.oid = con.conrelid
        WHERE con.connamespace = schema_name::regnamespace
          AND starts_with(rel.relname, 'firewall_')
          AND starts_with(con.conname, 'firewall_')
    LOOP
        EXECUTE format('ALTER TABLE %I.%I RENAME CONSTRAINT %I TO %I',
            schema_name, entry.relname, entry.conname, 'firemon' || substr(entry.conname, length('firewall') + 1));
    END LOOP;

    FOR entry IN
        SELECT relname, CASE relkind
            WHEN 'r' THEN 'TABLE'
            WHEN 'S' THEN 'SEQUENCE'
            WHEN 'i' THEN 'INDEX'
        END AS relation_type
        FROM pg_class
        WHERE relnamespace = schema_name::regnamespace
          AND relkind IN ('r', 'S', 'i')
          AND starts_with(relname, 'firewall_')
    LOOP
        EXECUTE format('ALTER %s %I.%I RENAME TO %I',
            entry.relation_type, schema_name, entry.relname, 'firemon' || substr(entry.relname, length('firewall') + 1));
    END LOOP;
END $$;
-- +goose StatementEnd

-- Keep grants while replacing their keys and tree parents.
INSERT INTO permissions (key, parent_key, name, sort)
SELECT replace(key, 'network:firewall', 'network:firemon'),
       replace(parent_key, 'network:firewall', 'network:firemon'),
       CASE WHEN key = 'network:firewall' THEN 'Firemon' ELSE name END, sort
FROM permissions
WHERE key = 'network:firewall' OR starts_with(key, 'network:firewall:');
UPDATE role_permissions
SET permission_key = replace(permission_key, 'network:firewall', 'network:firemon')
WHERE permission_key = 'network:firewall' OR starts_with(permission_key, 'network:firewall:');
UPDATE permissions
SET parent_key = replace(parent_key, 'network:firewall', 'network:firemon')
WHERE parent_key = 'network:firewall' OR starts_with(parent_key, 'network:firewall:');
DELETE FROM permissions WHERE key = 'network:firewall' OR starts_with(key, 'network:firewall:');

UPDATE devices
SET type = CASE WHEN type = 'firewall' THEN 'firemon' ELSE type END,
    role = CASE WHEN role = 'firewall' THEN 'firemon' ELSE role END
WHERE type = 'firewall' OR role = 'firewall';

ALTER TABLE deployments DROP CONSTRAINT deployment_template_risk;
UPDATE deployments SET template_id = 'firemon-policy' WHERE template_id = 'firewall-policy';
UPDATE deployment_targets
SET managed = jsonb_set(managed, '{kind}', '"firemon-policy"')
WHERE managed->>'kind' = 'firewall-policy';
ALTER TABLE deployments ADD CONSTRAINT deployment_template_risk CHECK (
    (template_id IN ('', 'firemon-policy', 'wireless-client') AND risk = 'high') OR
    (template_id = 'inspect-version' AND risk = 'standard') OR
    (template_id = 'ensure-vlan' AND risk = 'normal')
);

-- Change the names reported for both old and new runs.
CREATE OR REPLACE VIEW netops_runs (kind, id, actor_id, status, created_at, finished_at) AS
SELECT 'diagnostic'::text, id, user_id, status, started_at, finished_at FROM diagnostic_runs
UNION ALL SELECT 'deployment', id, created_by, status, created_at, finished_at FROM deployments
UNION ALL SELECT 'wireless.collection', id, requested_by, status, created_at, finished_at FROM wireless_collections
UNION ALL SELECT 'fabric.collection', id, created_by, status, created_at, finished_at FROM fabric_collections
UNION ALL SELECT 'fabric.change', id, created_by, status, created_at, finished_at FROM fabric_changes
UNION ALL SELECT 'firemon.import', id, created_by, status, created_at, finished_at FROM firemon_imports
UNION ALL SELECT 'firemon.collection', id, created_by, status, created_at, finished_at FROM firemon_collections
UNION ALL SELECT 'firemon.analysis', id, created_by, status, created_at, finished_at FROM firemon_analyses
UNION ALL SELECT 'firemon.draft', id, created_by, status, created_at, finished_at FROM firemon_drafts;

DROP TRIGGER record_activity ON firemon_imports;
CREATE TRIGGER record_activity AFTER INSERT OR UPDATE OF status OR DELETE ON firemon_imports
    FOR EACH ROW EXECUTE FUNCTION record_netops_run_event('firemon.import');
DROP TRIGGER record_activity ON firemon_collections;
CREATE TRIGGER record_activity AFTER INSERT OR UPDATE OF status OR DELETE ON firemon_collections
    FOR EACH ROW EXECUTE FUNCTION record_netops_run_event('firemon.collection');
DROP TRIGGER record_activity ON firemon_analyses;
CREATE TRIGGER record_activity AFTER INSERT OR UPDATE OF status OR DELETE ON firemon_analyses
    FOR EACH ROW EXECUTE FUNCTION record_netops_run_event('firemon.analysis');
DROP TRIGGER record_activity ON firemon_drafts;
CREATE TRIGGER record_activity AFTER INSERT OR UPDATE OF status OR DELETE ON firemon_drafts
    FOR EACH ROW EXECUTE FUNCTION record_netops_run_event('firemon.draft');

UPDATE netops_run_events
SET kind = 'firemon.' || split_part(kind, '.', 2)
WHERE kind IN ('firewall.import', 'firewall.collection', 'firewall.analysis', 'firewall.draft');

-- The original holders in quarantine and audit records are evidence.
-- Update names carried by job results, which are rendered as reason codes.
UPDATE firemon_analyses
SET error_code = 'firemon.' || substr(error_code, length('firewall.') + 1)
WHERE starts_with(error_code, 'firewall.');
UPDATE firemon_collection_targets
SET error_code = 'firemon.' || substr(error_code, length('firewall.') + 1)
WHERE starts_with(error_code, 'firewall.');
UPDATE firemon_drafts
SET error_code = 'firemon.' || substr(error_code, length('firewall.') + 1)
WHERE starts_with(error_code, 'firewall.');
UPDATE firemon_imports
SET error_code = 'firemon.' || substr(error_code, length('firewall.') + 1)
WHERE starts_with(error_code, 'firewall.');
UPDATE firemon_lifecycle_jobs
SET error_code = 'firemon.' || substr(error_code, length('firewall.') + 1)
WHERE starts_with(error_code, 'firewall.');

-- +goose Down
-- Restore the previous schema names in place so foreign keys and evidence IDs stay intact.
-- Renaming a key constraint also renames its backing index.
-- +goose StatementBegin
DO $$
DECLARE
    entry record;
    schema_name text := current_schema();
BEGIN
    FOR entry IN
        SELECT rel.relname, con.conname
        FROM pg_constraint con JOIN pg_class rel ON rel.oid = con.conrelid
        WHERE con.connamespace = schema_name::regnamespace
          AND starts_with(rel.relname, 'firemon_')
          AND starts_with(con.conname, 'firemon_')
    LOOP
        EXECUTE format('ALTER TABLE %I.%I RENAME CONSTRAINT %I TO %I',
            schema_name, entry.relname, entry.conname, 'firewall' || substr(entry.conname, length('firemon') + 1));
    END LOOP;

    FOR entry IN
        SELECT relname, CASE relkind
            WHEN 'r' THEN 'TABLE'
            WHEN 'S' THEN 'SEQUENCE'
            WHEN 'i' THEN 'INDEX'
        END AS relation_type
        FROM pg_class
        WHERE relnamespace = schema_name::regnamespace
          AND relkind IN ('r', 'S', 'i')
          AND starts_with(relname, 'firemon_')
    LOOP
        EXECUTE format('ALTER %s %I.%I RENAME TO %I',
            entry.relation_type, schema_name, entry.relname, 'firewall' || substr(entry.relname, length('firemon') + 1));
    END LOOP;
END $$;
-- +goose StatementEnd

-- Keep grants while replacing their keys and tree parents.
INSERT INTO permissions (key, parent_key, name, sort)
SELECT replace(key, 'network:firemon', 'network:firewall'),
       replace(parent_key, 'network:firemon', 'network:firewall'),
       CASE WHEN key = 'network:firemon' THEN '防火墙' ELSE name END, sort
FROM permissions
WHERE key = 'network:firemon' OR starts_with(key, 'network:firemon:');
UPDATE role_permissions
SET permission_key = replace(permission_key, 'network:firemon', 'network:firewall')
WHERE permission_key = 'network:firemon' OR starts_with(permission_key, 'network:firemon:');
UPDATE permissions
SET parent_key = replace(parent_key, 'network:firemon', 'network:firewall')
WHERE parent_key = 'network:firemon' OR starts_with(parent_key, 'network:firemon:');
DELETE FROM permissions WHERE key = 'network:firemon' OR starts_with(key, 'network:firemon:');

UPDATE devices
SET type = CASE WHEN type = 'firemon' THEN 'firewall' ELSE type END,
    role = CASE WHEN role = 'firemon' THEN 'firewall' ELSE role END
WHERE type = 'firemon' OR role = 'firemon';

ALTER TABLE deployments DROP CONSTRAINT deployment_template_risk;
UPDATE deployments SET template_id = 'firewall-policy' WHERE template_id = 'firemon-policy';
UPDATE deployment_targets
SET managed = jsonb_set(managed, '{kind}', '"firewall-policy"')
WHERE managed->>'kind' = 'firemon-policy';
ALTER TABLE deployments ADD CONSTRAINT deployment_template_risk CHECK (
    (template_id IN ('', 'firewall-policy', 'wireless-client') AND risk = 'high') OR
    (template_id = 'inspect-version' AND risk = 'standard') OR
    (template_id = 'ensure-vlan' AND risk = 'normal')
);

-- Change the names reported for both old and new runs.
CREATE OR REPLACE VIEW netops_runs (kind, id, actor_id, status, created_at, finished_at) AS
SELECT 'diagnostic'::text, id, user_id, status, started_at, finished_at FROM diagnostic_runs
UNION ALL SELECT 'deployment', id, created_by, status, created_at, finished_at FROM deployments
UNION ALL SELECT 'wireless.collection', id, requested_by, status, created_at, finished_at FROM wireless_collections
UNION ALL SELECT 'fabric.collection', id, created_by, status, created_at, finished_at FROM fabric_collections
UNION ALL SELECT 'fabric.change', id, created_by, status, created_at, finished_at FROM fabric_changes
UNION ALL SELECT 'firewall.import', id, created_by, status, created_at, finished_at FROM firewall_imports
UNION ALL SELECT 'firewall.collection', id, created_by, status, created_at, finished_at FROM firewall_collections
UNION ALL SELECT 'firewall.analysis', id, created_by, status, created_at, finished_at FROM firewall_analyses
UNION ALL SELECT 'firewall.draft', id, created_by, status, created_at, finished_at FROM firewall_drafts;

DROP TRIGGER record_activity ON firewall_imports;
CREATE TRIGGER record_activity AFTER INSERT OR UPDATE OF status OR DELETE ON firewall_imports
    FOR EACH ROW EXECUTE FUNCTION record_netops_run_event('firewall.import');
DROP TRIGGER record_activity ON firewall_collections;
CREATE TRIGGER record_activity AFTER INSERT OR UPDATE OF status OR DELETE ON firewall_collections
    FOR EACH ROW EXECUTE FUNCTION record_netops_run_event('firewall.collection');
DROP TRIGGER record_activity ON firewall_analyses;
CREATE TRIGGER record_activity AFTER INSERT OR UPDATE OF status OR DELETE ON firewall_analyses
    FOR EACH ROW EXECUTE FUNCTION record_netops_run_event('firewall.analysis');
DROP TRIGGER record_activity ON firewall_drafts;
CREATE TRIGGER record_activity AFTER INSERT OR UPDATE OF status OR DELETE ON firewall_drafts
    FOR EACH ROW EXECUTE FUNCTION record_netops_run_event('firewall.draft');

UPDATE netops_run_events
SET kind = 'firewall.' || split_part(kind, '.', 2)
WHERE kind IN ('firemon.import', 'firemon.collection', 'firemon.analysis', 'firemon.draft');

-- The original holders in quarantine and audit records are evidence.
-- Update names carried by job results, which are rendered as reason codes.
UPDATE firewall_analyses
SET error_code = 'firewall.' || substr(error_code, length('firemon.') + 1)
WHERE starts_with(error_code, 'firemon.');
UPDATE firewall_collection_targets
SET error_code = 'firewall.' || substr(error_code, length('firemon.') + 1)
WHERE starts_with(error_code, 'firemon.');
UPDATE firewall_drafts
SET error_code = 'firewall.' || substr(error_code, length('firemon.') + 1)
WHERE starts_with(error_code, 'firemon.');
UPDATE firewall_imports
SET error_code = 'firewall.' || substr(error_code, length('firemon.') + 1)
WHERE starts_with(error_code, 'firemon.');
UPDATE firewall_lifecycle_jobs
SET error_code = 'firewall.' || substr(error_code, length('firemon.') + 1)
WHERE starts_with(error_code, 'firemon.');

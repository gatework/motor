-- +goose Up
-- Read through to the authoritative records. A worker transition is visible
-- in the activity feed in the same transaction as the domain update.
CREATE VIEW netops_runs (kind, id, actor_id, status, created_at, finished_at) AS
SELECT 'diagnostic'::text, id, user_id, status, started_at, finished_at FROM diagnostic_runs
UNION ALL SELECT 'deployment', id, created_by, status, created_at, finished_at FROM deployments
UNION ALL SELECT 'wireless.collection', id, requested_by, status, created_at, finished_at FROM wireless_collections
UNION ALL SELECT 'fabric.collection', id, created_by, status, created_at, finished_at FROM fabric_collections
UNION ALL SELECT 'fabric.change', id, created_by, status, created_at, finished_at FROM fabric_changes
UNION ALL SELECT 'firewall.import', id, created_by, status, created_at, finished_at FROM firewall_imports
UNION ALL SELECT 'firewall.collection', id, created_by, status, created_at, finished_at FROM firewall_collections
UNION ALL SELECT 'firewall.analysis', id, created_by, status, created_at, finished_at FROM firewall_analyses
UNION ALL SELECT 'firewall.draft', id, created_by, status, created_at, finished_at FROM firewall_drafts;


CREATE TABLE netops_run_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind text NOT NULL,
    run_id bigint NOT NULL,
    status text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX netops_run_events_run_idx ON netops_run_events (kind, run_id, id);

-- +goose StatementBegin
CREATE FUNCTION record_netops_run_event() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        DELETE FROM netops_run_events WHERE kind = TG_ARGV[0] AND run_id = OLD.id;
    ELSIF TG_OP = 'INSERT' OR OLD.status IS DISTINCT FROM NEW.status THEN
        INSERT INTO netops_run_events (kind, run_id, status) VALUES (TG_ARGV[0], NEW.id, NEW.status);
    END IF;
    RETURN NULL;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER record_activity AFTER INSERT OR UPDATE OF status OR DELETE ON diagnostic_runs
    FOR EACH ROW EXECUTE FUNCTION record_netops_run_event('diagnostic');
CREATE TRIGGER record_activity AFTER INSERT OR UPDATE OF status OR DELETE ON deployments
    FOR EACH ROW EXECUTE FUNCTION record_netops_run_event('deployment');
CREATE TRIGGER record_activity AFTER INSERT OR UPDATE OF status OR DELETE ON wireless_collections
    FOR EACH ROW EXECUTE FUNCTION record_netops_run_event('wireless.collection');
CREATE TRIGGER record_activity AFTER INSERT OR UPDATE OF status OR DELETE ON fabric_collections
    FOR EACH ROW EXECUTE FUNCTION record_netops_run_event('fabric.collection');
CREATE TRIGGER record_activity AFTER INSERT OR UPDATE OF status OR DELETE ON fabric_changes
    FOR EACH ROW EXECUTE FUNCTION record_netops_run_event('fabric.change');
CREATE TRIGGER record_activity AFTER INSERT OR UPDATE OF status OR DELETE ON firewall_imports
    FOR EACH ROW EXECUTE FUNCTION record_netops_run_event('firewall.import');
CREATE TRIGGER record_activity AFTER INSERT OR UPDATE OF status OR DELETE ON firewall_collections
    FOR EACH ROW EXECUTE FUNCTION record_netops_run_event('firewall.collection');
CREATE TRIGGER record_activity AFTER INSERT OR UPDATE OF status OR DELETE ON firewall_analyses
    FOR EACH ROW EXECUTE FUNCTION record_netops_run_event('firewall.analysis');
CREATE TRIGGER record_activity AFTER INSERT OR UPDATE OF status OR DELETE ON firewall_drafts
    FOR EACH ROW EXECUTE FUNCTION record_netops_run_event('firewall.draft');
-- Existing rows provide a current observation; no prior transitions can be inferred.
INSERT INTO netops_run_events (kind, run_id, status)
SELECT kind, id, status FROM netops_runs;

-- +goose Down
DROP TRIGGER record_activity ON diagnostic_runs;
DROP TRIGGER record_activity ON deployments;
DROP TRIGGER record_activity ON wireless_collections;
DROP TRIGGER record_activity ON fabric_collections;
DROP TRIGGER record_activity ON fabric_changes;
DROP TRIGGER record_activity ON firewall_imports;
DROP TRIGGER record_activity ON firewall_collections;
DROP TRIGGER record_activity ON firewall_analyses;
DROP TRIGGER record_activity ON firewall_drafts;
DROP FUNCTION record_netops_run_event();
DROP TABLE netops_run_events;
DROP VIEW netops_runs;

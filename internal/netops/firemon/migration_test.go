package firemon_test

import (
	"testing"

	"github.com/pressly/goose/v3"

	"github.com/gatework/motor/internal/netops/firemon"
	"github.com/gatework/motor/internal/platform/database/dbtest"
	"github.com/gatework/motor/migrations"
)

// Both the v22 input and an already-applied provisional v23 have existed
// in development. Exercise the intermediate schema with its original keys.
func TestUpgradePreservesFirewallIdentity(t *testing.T) {
	t.Parallel()
	db := dbtest.New(t)
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	m, err := goose.NewProvider(goose.DialectPostgres, sqlDB, migrations.FS, goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if _, err = m.DownTo(ctx, 22); err != nil {
		t.Fatal(err)
	}
	fixture := `
	INSERT INTO devices (id,ip,name) VALUES (101,'192.0.2.1','FW01'),(102,'192.0.2.2','FW02'),(103,'192.0.2.3','legacy'),(90,'192.0.2.4','edge'),(104,'192.0.2.5','other');
	INSERT INTO firewall_domains (id,name) VALUES (92,'outside');
	INSERT INTO firewall_instances (id,device_id,domain_id,name,vendor,context,cluster,cluster_role)
	SELECT x.id,x.dev,CASE WHEN x.ctx='blue' THEN 92 ELSE d.id END,x.ctx,x.vendor,x.ctx,x.grp,x.role
	FROM (VALUES (201,101,'red','paloalto','ha','backup'),(202,102,'red','paloalto','ha','backup'),
		(203,101,'blue','paloalto','ha','backup'),(204,103,'legacy','srx','',''),(211,90,'default','hillstone','',''),(212,104,'default','hillstone','edge#1','backup')) x(id,dev,ctx,vendor,grp,role),
	firewall_domains d WHERE d.is_default;
	INSERT INTO firewall_snapshots (id,instance_id,revision,origin,vendor,semantic_digest,source_digest,complete)
	VALUES (301,201,repeat('a',64),'import','paloalto','historic','source',true);
	UPDATE firewall_instances SET current_snapshot_id=301 WHERE id=201;`
	if err = db.Exec(fixture).Error; err != nil {
		t.Fatal(err)
	}
	if _, err = m.UpTo(ctx, 23); err != nil {
		t.Fatal(err)
	}
	if _, err = m.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if db.Migrator().HasColumn(&firemon.Cluster{}, "failover") || db.Migrator().HasColumn(&firemon.Analysis{}, "design_inputs") {
		t.Fatal("unused firewall columns remain after upgrade")
	}
	var rows []firemon.Instance
	if err = db.Order("id").Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	if len(rows) != 6 || rows[0].ID != 201 || rows[0].CurrentSnapshotID == nil || *rows[0].CurrentSnapshotID != 301 || rows[3].Vendor != "srx" {
		t.Fatalf("historical identity changed: %+v", rows)
	}
	if *rows[0].ClusterID != *rows[1].ClusterID || *rows[1].ClusterID != *rows[2].ClusterID || rows[0].PolicyContextID != rows[1].PolicyContextID || rows[0].PolicyContextID == rows[2].PolicyContextID || rows[0].DomainID == 92 || rows[2].DomainID != 92 {
		t.Fatalf("wrong context mapping: %+v", rows)
	}
	if *rows[4].ClusterID == *rows[5].ClusterID {
		t.Fatal("a user group collided with a standalone display label")
	}
	var c firemon.Cluster
	if err = db.Take(&c, *rows[0].ClusterID).Error; err != nil || c.ActiveApplianceID != 0 || c.ConfirmedAt != nil {
		t.Fatalf("legacy backups became active: %+v, %v", c, err)
	}
	var mismatched int64
	if err = db.Raw("SELECT count(*) FROM firemon_instances i JOIN firemon_appliances a ON a.device_id=i.device_id WHERE a.cluster_id IS DISTINCT FROM i.cluster_id").Scan(&mismatched).Error; err != nil || mismatched != 0 {
		t.Fatalf("membership reconciliation: %d, %v", mismatched, err)
	}
	var historical firemon.Snapshot
	if err = db.Take(&historical, 301).Error; err != nil || historical.InstanceID != 201 || historical.SemanticDigest != "historic" {
		t.Fatalf("evidence changed: %+v, %v", historical, err)
	}
}

func TestRenamePreservesFiremonContracts(t *testing.T) {
	t.Parallel()
	db := dbtest.New(t)
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	m, err := goose.NewProvider(goose.DialectPostgres, sqlDB, migrations.FS, goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if _, err := m.DownTo(ctx, 27); err != nil {
		t.Fatal(err)
	}
	const fixture = `
		INSERT INTO permissions (key, parent_key, name) VALUES
		    ('network', NULL, 'Network'),
		    ('network:firewall', 'network', '防火墙'),
		    ('network:firewall:list', 'network:firewall', 'List');
		INSERT INTO roles (id, key, name) VALUES (71, 'viewer', 'Viewer');
		INSERT INTO role_permissions VALUES (71, 'network:firewall:list');
		INSERT INTO devices (id, ip, type, role) VALUES (41, '192.0.2.1', 'firewall', 'edge');
		INSERT INTO firewall_collections (id, kind, status, request_key, payload_hash, target_count, created_by)
		VALUES (51, 'capture', 'queued', 'capture-51', 'capture-hash', 1, 71);
		INSERT INTO deployments (id, title, status, request_key, payload_hash, created_by, template_id, risk)
		VALUES (61, 'Reviewed change', 'draft', 'deploy-61', 'deploy-hash', 71, 'firewall-policy', 'high');
		INSERT INTO deployment_targets (deployment_id, device_id, device_ip, profile, script, script_sha256, command_count, status, managed)
		VALUES (61, 41, '192.0.2.1', 'panos', 'script', 'script-hash', 1, 'pending', '{"kind":"firewall-policy","sourceId":7}');`
	if err := db.Exec(fixture).Error; err != nil {
		t.Fatal(err)
	}

	check := func(namespace, status, timeline string) {
		t.Helper()
		cases := []struct{ sql, want string }{
			{`SELECT permission_key || '|' || parent_key FROM role_permissions JOIN permissions ON key = permission_key WHERE role_id = 71`,
				"network:" + namespace + ":list|network:" + namespace},
			{`SELECT type || '|' || role FROM devices WHERE id = 41`, namespace + "|edge"},
			{`SELECT template_id || '|' || (managed->>'kind') || '|' || (managed->>'sourceId') FROM deployments d JOIN deployment_targets t ON t.deployment_id = d.id WHERE d.id = 61`,
				namespace + "-policy|" + namespace + "-policy|7"},
			{`SELECT kind || '|' || status FROM netops_runs WHERE id = 51 AND actor_id = 71`, namespace + ".collection|" + status},
			{`SELECT string_agg(kind || '|' || status, ',' ORDER BY id) FROM netops_run_events WHERE run_id = 51`, timeline},
		}
		for _, tc := range cases {
			var got string
			if err := db.Raw(tc.sql).Row().Scan(&got); err != nil || got != tc.want {
				t.Errorf("%s: got %q, want %q: %v", tc.sql, got, tc.want, err)
			}
		}
	}
	if _, err := m.UpTo(ctx, 28); err != nil {
		t.Fatal(err)
	}
	check("firemon", "queued", "firemon.collection|queued")
	if err := db.Exec(`UPDATE firemon_collections SET status = 'running' WHERE id = 51`).Error; err != nil {
		t.Fatal(err)
	}
	check("firemon", "running", "firemon.collection|queued,firemon.collection|running")
	if _, err := m.DownTo(ctx, 27); err != nil {
		t.Fatal(err)
	}
	check("firewall", "running", "firewall.collection|queued,firewall.collection|running")
}

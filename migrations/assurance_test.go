package migrations_test

import (
	"testing"

	"github.com/pressly/goose/v3"
	"gorm.io/gorm"

	"github.com/gatework/motor/internal/platform/database/dbtest"
	"github.com/gatework/motor/migrations"
)

// An upgraded installation must retain its old inventory and plans without
// treating old observations, approvals or circuit item IDs as newly verified.
func TestAssuranceUpgrade(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := dbtest.New(t).WithContext(ctx)
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	m, err := goose.NewProvider(goose.DialectPostgres, sqlDB, migrations.FS, goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.DownTo(ctx, 36); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(legacyAssuranceRows).Error; err != nil {
		t.Fatal(err)
	}

	for pass := range 2 {
		if _, err = m.UpTo(ctx, 42); err != nil {
			t.Fatalf("upgrade %d: %v", pass+1, err)
		}
		checkLegacyRows(t, db)
		checkAssuranceUpgrade(t, db)
		assertMigrationState(t, db, `SELECT execution_owner='unassigned' AND owner_identity_generation=0
			AND NOT EXISTS (SELECT FROM fabric_refreshes) FROM fabric_members WHERE device_id=101`)
		if pass == 1 {
			break
		}
		if err := db.Exec(`
			INSERT INTO assurance_assessments(actor,request_key,query,status)
				VALUES(7,'19294075-31f6-4716-9160-261e9129208a','{}','queued');
			INSERT INTO fabric_checks(change_id,phase,result) VALUES(401,'before','unknown');
			INSERT INTO device_identity_confirmations(device_id,generation,ip,previous_serial,accepted_serial,confirmed_by,reason)
				VALUES(101,1,'192.0.2.1','A','B',7,'replacement');
			UPDATE port_bindings SET endpoint='192.0.2.50',vrf='blue',state='manual' WHERE device_id=101;
			UPDATE fabric_changes SET review_digest='prior approval' WHERE id=401;
			UPDATE fabric_members SET source='manual',status='manual',execution_owner='motor',
				owner_identity_generation=1 WHERE device_id=101;
			INSERT INTO fabric_refreshes(device_id,fabric_id,member_generation,identity_generation,invalidated_at)
				SELECT device_id,fabric_id,generation,owner_identity_generation,now()
				FROM fabric_members WHERE device_id=101;
			INSERT INTO fabric_observation_attempts(collection_id,device_id,dimension,fabric_id,member_generation,identity_generation,status,observation,observed_at)
				SELECT 301,device_id,'config',fabric_id,generation,1,'failed','{}',now() FROM fabric_members WHERE device_id=101`).Error; err != nil {
			t.Fatal(err)
		}
		if _, err = m.DownTo(ctx, 41); err != nil {
			t.Fatal(err)
		}
		assertMigrationState(t, db, `SELECT state='pending' AND version=2 AND endpoint='192.0.2.50'
			FROM port_bindings WHERE device_id=101`)
		assertMigrationState(t, db, `SELECT review_digest='' FROM fabric_changes WHERE id=401`)
		assertMigrationState(t, db, `SELECT status='failed' AND attempt_status='failed'
			FROM fabric_observations WHERE device_id=101 AND dimension='config'`)
		if _, err = m.DownTo(ctx, 36); err != nil {
			t.Fatal(err)
		}
		checkLegacyRows(t, db)
		assertMigrationState(t, db, `SELECT to_regclass('port_bindings') IS NULL AND to_regclass('fabric_checks') IS NULL
			AND to_regclass('assurance_assessments') IS NULL AND to_regclass('device_identity_confirmations') IS NULL
			AND to_regclass('fabric_observation_attempts') IS NULL AND to_regclass('fabric_member_generation_seq') IS NULL
			AND to_regclass('fabric_refreshes') IS NULL`)
	}
}

func checkLegacyRows(t *testing.T, db *gorm.DB) {
	t.Helper()
	assertMigrationState(t, db, `SELECT count(*)=4
		AND bool_or(circuit_no='A' AND a_interface='Eth1/1' AND a_zabbix_in_item='111')
		AND bool_or(circuit_no='Z' AND z_interface='Ethernet1/1' AND z_zabbix_out_item='222')
		FROM circuits`)
	assertMigrationState(t, db, `SELECT serial='A' AND notes='manual note' AND version=8 FROM devices WHERE id=101`)
	assertMigrationState(t, db, `SELECT observation='{"old":true}'::jsonb AND collection_id=301 FROM fabric_observations WHERE device_id=101`)
	assertMigrationState(t, db, `SELECT plan='legacy plan' AND plan_sha256='legacy digest' FROM fabric_change_targets WHERE change_id=401`)
	assertMigrationState(t, db, `SELECT script='show version' AND status='pending' FROM deployment_targets WHERE deployment_id=501`)
}

func checkAssuranceUpgrade(t *testing.T, db *gorm.DB) {
	t.Helper()
	assertMigrationState(t, db, `SELECT identity_generation=1 AND NOT identity_conflict AND pending_serial='' FROM devices WHERE id=101`)
	assertMigrationState(t, db, `SELECT count(*)=1 AND bool_and(device_id=101 AND generation=1 AND port='Ethernet1/1'
		AND state='pending' AND host_id='' AND items='{}'::jsonb AND version=1) FROM port_bindings`)
	assertMigrationState(t, db, `SELECT generation>0 FROM fabric_members WHERE device_id=101`)
	assertMigrationState(t, db, `SELECT member_generation=0 AND identity_generation=0
		FROM fabric_collection_targets WHERE collection_id=301`)
	assertMigrationState(t, db, `SELECT member_generation=0 AND identity_generation=0 AND fabric_id=0 AND attempt_collection_id IS NULL
		FROM fabric_observations WHERE device_id=101`)
	assertMigrationState(t, db, `SELECT review_digest='' AND assurance_scope IS NULL
		AND runtime_result='not_checked' AND business_result='not_checked'
		FROM fabric_changes c JOIN fabric_change_targets t ON c.id=t.change_id WHERE c.id=401`)
	assertMigrationState(t, db, `SELECT identity_snapshot IS NULL FROM deployment_targets WHERE deployment_id=501`)
	assertMigrationState(t, db, `SELECT NOT EXISTS(SELECT FROM assurance_assessments) AND NOT EXISTS(SELECT FROM fabric_checks)
		AND NOT EXISTS(SELECT FROM device_identity_confirmations) AND NOT EXISTS(SELECT FROM fabric_observation_attempts)`)
}

func assertMigrationState(t *testing.T, db *gorm.DB, query string) {
	t.Helper()
	var ok bool
	if err := db.Raw(query).Row().Scan(&ok); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	if !ok {
		t.Fatalf("migration invariant failed: %s", query)
	}
}

const legacyAssuranceRows = `
INSERT INTO devices(id,ip,name,serial,notes,version) VALUES(101,'192.0.2.1','leaf1','A','manual note',8);
INSERT INTO circuits(circuit_no,name,provider,status,a_device_id,a_interface,a_zabbix_host_id,a_zabbix_in_item)
	VALUES('A','primary','p','active',101,'Eth1/1','10','111'),
	      ('S','retired','p','suspended',101,'Eth1/2','10','333'),
	      ('U','unmonitored','p','active',101,'Eth1/3','','');
INSERT INTO circuits(circuit_no,name,provider,status,z_device_id,z_interface,z_zabbix_host_id,z_zabbix_out_item)
	VALUES('Z','secondary','p','active',101,'Ethernet1/1','10','222');
INSERT INTO fabrics(id,code,name) VALUES(201,'west','West');
INSERT INTO fabric_members(device_id,fabric_id,status) VALUES(101,201,'matched');
INSERT INTO fabric_collections(id,fabric_id,mode,trigger,status) VALUES(301,201,'all','manual','succeeded');
INSERT INTO fabric_collection_targets(collection_id,device_id,device_ip,status) VALUES(301,101,'192.0.2.1','complete');
INSERT INTO fabric_observations(device_id,dimension,status,observation,observed_at,collection_id,attempted_at,attempt_status)
	VALUES(101,'config','complete','{"old":true}',now(),301,now(),'complete');
INSERT INTO fabric_changes(id,fabric_id,request_key,payload_hash,kind,vni,status,created_by)
	VALUES(401,201,'old','old payload','vlan_vni_add',10010,'draft',7);
INSERT INTO fabric_change_targets(change_id,device_id,position,device_ip,profile,vlan,plan,plan_sha256,expected_fingerprint,commands,rollback,status)
	VALUES(401,101,1,'192.0.2.1','nxos',10,'legacy plan','legacy digest','legacy fingerprint','{}','{}','pending');
INSERT INTO deployments(id,title,status,request_key,payload_hash,created_by)
	VALUES(501,'legacy deployment','draft','old','old payload',7);
INSERT INTO deployment_targets(deployment_id,device_id,device_ip,profile,script,script_sha256,command_count,status)
	VALUES(501,101,'192.0.2.1','nxos','show version','legacy digest',1,'pending');`

package assurance

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/hibiken/asynq"
	"github.com/jackc/pgx/v5/pgconn"
	"gorm.io/gorm"

	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/database/dbtest"
)

type testQueue struct{ pending *asynq.Task }

func (q *testQueue) EnqueueContext(_ context.Context, t *asynq.Task, _ ...asynq.Option) (*asynq.TaskInfo, error) {
	q.pending = t
	return &asynq.TaskInfo{}, nil
}

func diagnosticService(t *testing.T) (*Service, device.Device) {
	t.Helper()
	db := dbtest.New(t)
	d := device.Device{IP: "192.0.2.1", Name: "leaf1", Status: device.StatusActive, Version: 1, GroupSource: device.SourceAuto, ClassificationSource: device.SourceAuto}
	if err := db.Create(&d).Error; err != nil {
		t.Fatal(err)
	}
	return New(db, nil, nil, Config{}), d
}

func TestAssessmentOwnershipAndReplay(t *testing.T) {
	t.Parallel()
	s, d := diagnosticService(t)
	ctx := t.Context()
	queue := &testQueue{}
	visits := 0
	s.Configure(queue, func(_ context.Context, q Query) ([]Location, error) {
		visits++
		return []Location{{DeviceID: q.DeviceID, Port: q.Port, Coverage: "complete", IdentityGeneration: d.IdentityGeneration}}, nil
	}, func(_ context.Context, _ int64, key string) (bool, error) { return key == PermQuery, nil })
	q := Query{DeviceID: d.ID, Port: "Eth1/1", RequestKey: "9b3a654a-170e-41ff-941a-5546d692a523"}
	a, err := s.Start(ctx, 5, q)
	if err != nil || a.Status != "queued" {
		t.Fatalf("start: %+v %v", a, err)
	}
	for range 2 {
		if err := s.run(ctx, queue.pending); err != nil {
			t.Fatal(err)
		}
	}
	b, err := s.Start(ctx, 5, q)
	if err != nil || b.ID != a.ID || b.Status != "partial" || visits != 1 || len(b.Result) != 1 || len(b.Result[0].Evidence) != 2 {
		t.Fatalf("replay: %+v %v", b, err)
	}
	if _, err := s.Get(ctx, 6, a.ID); !errors.Is(err, apperr.ErrNotFound) {
		t.Fatalf("cross-actor request: %v", err)
	}
	q.Port = "Eth1/2"
	if _, err := s.Start(ctx, 5, q); !errors.Is(err, apperr.ErrConflict) {
		t.Fatalf("payload conflict: %v", err)
	}
}

func TestBindingsAreScopedAndVersioned(t *testing.T) {
	t.Parallel()
	s, d := diagnosticService(t)
	ctx := t.Context()
	s.client = matchClient(t, "IF-MIB", false)
	loc := Location{DeviceID: d.ID, Port: "Eth1/1", Coverage: "complete"}
	b, err := s.resolveBinding(ctx, 1, d, loc, true)
	if err != nil || b.State != "automatic" || b.ID == 0 {
		t.Fatalf("auto binding: %v %v", b, err)
	}
	scope, err := s.Freeze(s.db, d.ID, d.IdentityGeneration, []string{"Ethernet1/1"})
	if err != nil || len(scope.Bindings) != 1 {
		t.Fatalf("scope: %+v %v", scope, err)
	}
	inactive, err := s.Freeze(s.db, d.ID, 1, []string{"Ethernet1/10"})
	if err != nil || len(inactive.Bindings) != 0 {
		t.Fatalf("wrong port in scope: %+v %v", inactive, err)
	}
	if _, err := s.Freeze(s.db, d.ID, 2, scope.Ports); !errors.Is(err, errBinding) {
		t.Fatalf("replacement inherited bindings: %v", err)
	}
	s.client = (&monitorScenario{mode: "healthy", since: time.Now().Add(-time.Second)}).client(t)
	in := BindingInput{DeviceID: d.ID, Port: "Ethernet1/1", Generation: 1, Version: 1, HostID: b.HostID, Items: b.Items}
	manual, err := s.Bind(ctx, 2, b.ID, in)
	if err != nil || manual.Version != 2 || manual.State != "manual" {
		t.Fatalf("manual: %v %v", manual, err)
	}
	if _, err := s.Bind(ctx, 2, b.ID, in); !errors.Is(err, apperr.ErrConflict) {
		t.Fatalf("stale revision: %v", err)
	}
	if err := s.Recheck(s.db, d.ID, 1, scope); !errors.Is(err, errBinding) {
		t.Fatalf("scope change: %v", err)
	}
	current, err := s.resolveBinding(ctx, 1, d, loc, true)
	if err != nil || current.State != "manual" || current.Version != 2 || current.Template != "" {
		t.Fatalf("manual overwritten: %v %v", current, err)
	}
}

func TestRecheckSerializesCircuitActivation(t *testing.T) {
	t.Parallel()
	s, d := diagnosticService(t)
	const insert = `INSERT INTO circuits(circuit_no,name,provider,status,a_device_id,a_interface,a_zabbix_host_id,a_zabbix_in_item)
 VALUES ('review','line','carrier','planned',?,'Eth1/1','77','78')`
	if err := s.db.Exec(insert, d.ID).Error; err != nil {
		t.Fatal(err)
	}
	scope, err := s.Freeze(s.db, d.ID, 1, []string{"Ethernet1/1"})
	if err != nil {
		t.Fatal(err)
	}
	err = s.db.Transaction(func(tx *gorm.DB) error {
		if err := s.Recheck(tx, d.ID, 1, scope); err != nil {
			return err
		}
		var n int64
		err := s.db.Raw("SELECT id FROM circuits WHERE circuit_no = 'review' FOR UPDATE NOWAIT").Scan(&n).Error
		if pg, ok := errors.AsType[*pgconn.PgError](err); !ok || pg.Code != "55P03" {
			return errors.New("unlocked pending circuit could be activated before intent")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.db.Exec("UPDATE circuits SET status='active',version=version+1 WHERE circuit_no='review'").Error; err != nil {
		t.Fatal(err)
	}
	if err := s.Recheck(s.db, d.ID, 1, scope); !errors.Is(err, errBinding) {
		t.Fatalf("unverified circuit accepted: %v", err)
	}
}

package device_test

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/hibiken/asynq"

	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/database/dbtest"
)

type fakeSource struct{ facts []device.Facts }

func (f fakeSource) Configured() bool { return true }

func (f fakeSource) Fetch(context.Context) ([]device.Facts, error) { return f.facts, nil }

func TestSyncer_KeepsManualFields(t *testing.T) {
	t.Parallel()
	db := dbtest.New(t)
	ctx := t.Context()
	groups := device.NewGroups(db)
	szx9, err := groups.Create(ctx, 1, device.GroupInput{Code: "szx9", Name: "SZX9", Marker: "szx9", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	src := fakeSource{facts: []device.Facts{
		{IP: "10.1.0.1", Name: "SZX9-CSW01", Vendor: "huawei"},
		{IP: "10.1.0.2", Serial: "SHA-FW01", Vendor: "hillstone"},
	}}
	s := device.NewSyncer(db, nil, src, nil)
	run := func() {
		t.Helper()
		if err := db.Model(&device.SyncState{}).Where("id = 1").Updates(map[string]any{"run_id": 1, "status": device.SyncQueued}).Error; err != nil {
			t.Fatal(err)
		}
		if err := s.RunSync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	run()

	svc := device.NewService(db)
	list, err := svc.List(ctx, device.Filter{})
	if err != nil || list.Count != 2 {
		t.Fatalf("List() = %d, %v", list.Count, err)
	}
	csw := list.List[0]
	if csw.Role != "core_switch" || csw.GroupID == nil || *csw.GroupID != szx9.ID {
		t.Fatalf("classified device = %+v", csw)
	}

	// Pin the firewall's role by hand; the next sync must keep it.
	fw := list.List[1]
	if _, err := svc.Update(ctx, 1, fw.ID, device.Update{
		Version: fw.Version, GroupSource: device.SourceAuto, Role: "edge", Type: "firewall",
		ClassificationSource: device.SourceManual, Status: device.StatusActive,
	}); err != nil {
		t.Fatal(err)
	}
	run()
	got, err := svc.Get(ctx, fw.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Role != "edge" || got.Status != device.StatusActive {
		t.Fatalf("after resync = role %s status %s, want manual role kept", got.Role, got.Status)
	}
	got, err = svc.Update(ctx, 1, fw.ID, device.Update{Version: got.Version, GroupSource: device.SourceAuto, ClassificationSource: device.SourceAuto, Status: device.StatusActive})
	if err != nil || got.Role != "firewall" || got.Type != "firewall" {
		t.Fatalf("restore auto from serial = %+v, %v", got, err)
	}
	st, err := s.Status(ctx)
	if err != nil || st.Status != device.SyncSucceeded || st.Updated != 2 || st.Imported != 0 {
		t.Fatalf("Status() = %+v, %v", st, err)
	}
}

func TestSyncer_RecoversQueuedRequest(t *testing.T) {
	t.Parallel()
	db := dbtest.New(t)
	queue := &syncQueue{}
	s := device.NewSyncer(db, queue, fakeSource{}, slog.New(slog.DiscardHandler))
	view, err := s.Request(t.Context(), 7)
	if err != nil || view.Status != device.SyncQueued || view.RunID == 0 {
		t.Fatalf("Request() = %+v, %v", view, err)
	}
	if err := s.Recover(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(queue.tasks) != 2 {
		t.Fatalf("dispatched %d tasks, want 2", len(queue.tasks))
	}
	mux := asynq.NewServeMux()
	s.Register(mux)
	for _, job := range queue.tasks {
		if err := mux.ProcessTask(t.Context(), job); err != nil {
			t.Fatal(err)
		}
	}
	next, err := s.Request(t.Context(), 7)
	if err != nil || next.RunID <= view.RunID {
		t.Fatalf("next request = %+v, %v", next, err)
	}
	if err := mux.ProcessTask(t.Context(), queue.tasks[0]); err != nil {
		t.Fatal(err)
	}
	latest, err := s.Status(t.Context())
	if err != nil || latest.Status != device.SyncQueued || latest.RunID != next.RunID {
		t.Fatalf("stale delivery changed run: %+v, %v", latest, err)
	}
}

type syncQueue struct{ tasks []*asynq.Task }

func (q *syncQueue) EnqueueContext(_ context.Context, t *asynq.Task, _ ...asynq.Option) (*asynq.TaskInfo, error) {
	q.tasks = append(q.tasks, t)
	if len(q.tasks) == 1 {
		return nil, errors.New("redis unavailable")
	}
	return &asynq.TaskInfo{}, nil
}

type discoveryFunc func(context.Context) ([]device.Facts, error)

func (discoveryFunc) Configured() bool { return true }

func (f discoveryFunc) Fetch(ctx context.Context) ([]device.Facts, error) { return f(ctx) }

func TestSyncer_ExpiredRunCannotPublish(t *testing.T) {
	t.Parallel()
	db := dbtest.New(t)
	queue := &syncQueue{}
	var syncer *device.Syncer
	source := discoveryFunc(func(ctx context.Context) ([]device.Facts, error) {
		// Recovery and a new request arrive while the old worker is fetching.
		if err := db.WithContext(ctx).Model(&device.SyncState{}).Where("id = 1").
			Update("started_at", time.Now().Add(-time.Hour)).Error; err != nil {
			return nil, err
		}
		if err := syncer.Recover(ctx); err != nil {
			return nil, err
		}
		if _, err := syncer.Request(ctx, 9); err != nil {
			return nil, err
		}
		return []device.Facts{{IP: "192.0.2.4", Name: "obsolete"}}, nil
	})
	syncer = device.NewSyncer(db, queue, source, slog.New(slog.DiscardHandler))
	first, err := syncer.Request(t.Context(), 7)
	if err != nil {
		t.Fatal(err)
	}
	mux := asynq.NewServeMux()
	syncer.Register(mux)
	if err := mux.ProcessTask(t.Context(), queue.tasks[0]); err != nil {
		t.Fatal(err)
	}
	latest, err := syncer.Status(t.Context())
	if err != nil || latest.Status != device.SyncQueued || latest.RunID <= first.RunID {
		t.Fatalf("superseding request = %+v, %v", latest, err)
	}
	devices, err := device.NewService(db).List(t.Context(), device.Filter{})
	if err != nil || devices.Count != 0 {
		t.Fatalf("inventory after stale run: %+v, %v", devices, err)
	}
}

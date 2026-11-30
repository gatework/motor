package wireless

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/hibiken/asynq"
	"gorm.io/gorm"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/platform/database/dbtest"
)

type fakeTasks struct {
	mu  sync.Mutex
	ids []string
}

func (f *fakeTasks) EnqueueContext(_ context.Context, _ *asynq.Task, opts ...asynq.Option) (*asynq.TaskInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, o := range opts {
		if o.Type() == asynq.TaskIDOpt {
			f.ids = append(f.ids, o.Value().(string))
		}
	}
	return &asynq.TaskInfo{}, nil
}

type fakeConnections struct{}

func (fakeConnections) Effective(_ context.Context, id int64) (access.Connection, error) {
	return access.Connection{DeviceID: id, Profile: "h3c_wireless"}, nil
}

type fakeResolver struct{ devices *device.Service }

func (r fakeResolver) Resolve(ctx context.Context, id int64, _ access.Mode) (access.Target, error) {
	d, err := r.devices.Get(ctx, id)
	if err != nil {
		return access.Target{}, err
	}
	return access.Target{Device: d, Profile: "h3c_wireless"}, nil
}

type fixture struct {
	db      *gorm.DB
	svc     *Service
	runner  *Runner
	leases  *access.Leases
	tasks   *fakeTasks
	outputs map[string]string
	wlc, sw device.Device
}

func setup(t *testing.T) *fixture {
	t.Helper()
	db := dbtest.New(t)
	f := &fixture{db: db, tasks: &fakeTasks{}, leases: access.NewLeases(db), outputs: h3cOutputs(t)}
	for _, d := range []*device.Device{
		{IP: "10.8.0.1", Name: "SZX9-WLC01", Serial: "WLC-SERIAL-0001", Vendor: "h3c", Type: ControllerType, Role: ControllerType},
		{IP: "10.8.0.2", Name: "SZX9-SW01", Vendor: "h3c", Type: "switch", Role: "access_switch"},
	} {
		d.Status, d.GroupSource, d.ClassificationSource, d.Version = device.StatusActive, device.SourceAuto, device.SourceAuto, 1
		if err := db.Create(d).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Where("type = ?", ControllerType).Take(&f.wlc).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Where("type = ?", "switch").Take(&f.sw).Error; err != nil {
		t.Fatal(err)
	}
	devices := device.NewService(db)
	f.svc = NewService(db, f.tasks, devices, fakeConnections{}, Config{})
	dial := func(context.Context, access.Target) (CollectionSession, error) {
		return fakeSession{outputs: f.outputs}, nil
	}
	f.runner = NewRunner(f.svc, fakeResolver{devices: devices}, f.leases, dial, slog.New(slog.DiscardHandler))
	return f
}

// collectNow queues and runs one collection.
func (f *fixture) collectNow(t *testing.T, in CollectInput) Collection {
	t.Helper()
	c, err := f.svc.Collect(t.Context(), 1, f.wlc.ID, in)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.runner.RunCollect(t.Context(), c.ID); err != nil {
		t.Fatal(err)
	}
	got, err := f.svc.Collection(t.Context(), f.wlc.ID, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func (f *fixture) apByName(t *testing.T, name string) AccessPoint {
	t.Helper()
	res, err := f.svc.AccessPoints(t.Context(), f.wlc.ID, ResourceFilter{AP: name, ExactAP: true})
	if err != nil || len(res.List) != 1 {
		t.Fatalf("AccessPoints(%s) = %+v, %v", name, res, err)
	}
	return res.List[0]
}

func TestCollection_StoresCompleteEvidence(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	c := f.collectNow(t, CollectInput{})
	if c.Status != CollectionSucceeded || len(c.Results) != 4 {
		t.Fatalf("collection = %s %+v", c.Status, c.Results)
	}
	if diff := cmp.Diff([]string{collectTaskID(c.ID)}, f.tasks.ids); diff != "" {
		t.Errorf("enqueued (-want +got):\n%s", diff)
	}
	detail, err := f.svc.Controller(ctx, f.wlc.ID)
	if err != nil {
		t.Fatal(err)
	}
	wantCounts := Counts{AccessPoints: 2, OnlineAPs: 1, Radios: 2, BSSes: 2, Clients: 2}
	if diff := cmp.Diff(wantCounts, detail.Counts); diff != "" {
		t.Errorf("counts (-want +got):\n%s", diff)
	}
	if detail.Platform != "h3c" || len(detail.Coverage) != 4 || detail.Coverage[0].Stale {
		t.Errorf("detail = platform %q coverage %+v", detail.Platform, detail.Coverage)
	}
	if diff := cmp.Diff([]string{DimAccessPoints, DimRadios, DimBSSes, DimClients, DimLLDP}, detail.SupportedDimensions); diff != "" {
		t.Errorf("supported (-want +got):\n%s", diff)
	}

	planCoverage, err := f.svc.clientCoverage(ctx, []int64{f.wlc.ID})
	if err != nil || planCoverage[f.wlc.ID].ControllerSerialDigest != serialDigest(f.wlc.Serial) {
		t.Fatalf("collected controller identity missing: %v", err)
	}
	// The lease was released: the device is free again.
	if err := f.leases.Acquire(ctx, f.wlc.ID, "probe", time.Minute); err != nil {
		t.Fatalf("lease after collection: %v", err)
	}
	if err := f.leases.Release(ctx, f.wlc.ID, "probe", access.OutcomeKnown, ""); err != nil {
		t.Fatal(err)
	}

	lab := f.apByName(t, "AP-LAB")
	ap, err := f.svc.AccessPoint(ctx, lab.ID)
	if err != nil || ap.Counts.Radios != 1 || ap.Counts.BSSes != 1 || ap.Counts.Clients != 1 {
		t.Fatalf("AccessPoint() = %+v, %v", ap.Counts, err)
	}
	found, err := f.svc.SearchClients(ctx, ClientSearch{ResourceFilter{Keyword: "01:01"}, 0})
	if err != nil || found.Count != 1 || found.List[0].ControllerName != "SZX9-WLC01" {
		t.Fatalf("SearchClients() = %+v, %v", found, err)
	}
	cd, err := f.svc.Client(ctx, found.List[0].ID)
	if err != nil || cd.AccessPoint == nil || cd.AccessPoint.Name != "AP-LAB" {
		t.Fatalf("Client() = %+v, %v", cd, err)
	}
	rows, err := f.svc.Controllers(ctx, ControllerFilter{})
	if err != nil || rows.Count != 1 || rows.List[0].Clients != 2 || rows.List[0].LastCollection == nil {
		t.Fatalf("Controllers() = %+v, %v", rows, err)
	}
	groups, err := f.svc.Groups(ctx)
	if err != nil || len(groups) != 1 || groups[0].GroupID != nil || groups[0].Controllers != 1 {
		t.Fatalf("Groups() = %+v, %v", groups, err)
	}
	sw, err := f.svc.Switches(ctx, SwitchFilter{})
	if err != nil || sw.Count != 1 {
		t.Fatalf("Switches() = %+v, %v", sw, err)
	}
}

func TestCollection_IncompleteKeepsFactsAndMetadataSurvives(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	f.collectNow(t, CollectInput{})
	hall := f.apByName(t, "AP-HALL")
	hall2, err := f.svc.UpdateManagement(ctx, 7, hall.ID, ManagementInput{Version: hall.Version, Alias: " 大厅 ", Owner: "网络组"})
	if err != nil || hall2.Alias != "大厅" || hall2.Version != hall.Version+1 {
		t.Fatalf("UpdateManagement() = %+v, %v", hall2, err)
	}
	if _, err := f.svc.UpdateManagement(ctx, 7, hall.ID, ManagementInput{Version: hall.Version}); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale UpdateManagement() = %v", err)
	}
	if _, err := f.svc.Associate(ctx, 7, hall.ID, NeighborInput{Version: hall2.Version, DeviceID: new(int64(9999))}); !errors.Is(err, ErrNeighborDevice) {
		t.Fatalf("Associate(unknown) = %v", err)
	}
	hall3, err := f.svc.Associate(ctx, 7, hall.ID, NeighborInput{Version: hall2.Version, DeviceID: &f.sw.ID, Interface: "GE1/0/1"})
	if err != nil || hall3.NeighborInterface != "GE1/0/1" {
		t.Fatalf("Associate() = %+v, %v", hall3, err)
	}

	// Clients rejected, AP-HALL gone from the AP list.
	aps, _, _ := strings.Cut(f.outputs["display wlan ap all verbose"], "AP name : AP-HALL")
	f.outputs["display wlan ap all verbose"] = strings.Replace(aps, "Total number of APs : 2", "Total number of APs : 1", 1)
	delete(f.outputs, "display wlan client verbose")
	c := f.collectNow(t, CollectInput{Dimensions: []string{DimAccessPoints, DimClients}})
	if c.Status != CollectionPartial {
		t.Fatalf("collection = %s %+v", c.Status, c.Results)
	}
	got := f.apByName(t, "AP-HALL")
	if got.Present || got.Alias != "大厅" || got.NeighborDeviceID == nil || got.Version != hall3.Version {
		t.Fatalf("absent AP = %+v, want metadata kept", got)
	}
	clients, err := f.svc.Clients(ctx, f.wlc.ID, ResourceFilter{})
	if err != nil || clients.Count != 2 {
		t.Fatalf("clients after failed read = %d, %v; want the last complete 2", clients.Count, err)
	}
	locations, err := f.svc.SearchClients(ctx, ClientSearch{})
	if err != nil || len(locations.List) == 0 {
		t.Fatalf("retained clients: %+v, %v", locations, err)
	}
	for _, row := range locations.List {
		if row.Coverage == nil || row.Coverage.Status == "complete" || row.Coverage.CompleteAt == nil || !row.Coverage.CompleteAt.Equal(row.ObservedAt) {
			t.Fatalf("retained client lacks latest dimension outcome: %+v", row)
		}
	}
	analysis, err := f.svc.Analyze(ctx, f.wlc.ID)
	if err != nil {
		t.Fatal(err)
	}
	byCheck := map[string]CheckResult{}
	for _, r := range analysis.Checks {
		if r.Check == CheckAPAvailability || r.Check == CheckClientAssociation {
			cur := byCheck[r.Check]
			cur.Healthy += r.Healthy
			cur.Affected += r.Affected
			cur.Unknown += r.Unknown
			byCheck[r.Check] = cur
		}
	}
	want := map[string]CheckResult{
		CheckAPAvailability:    {Healthy: 1, Unknown: 1}, // AP-HALL absent
		CheckClientAssociation: {Unknown: 2},             // last client read failed
	}
	if diff := cmp.Diff(want, byCheck); diff != "" {
		t.Errorf("analysis (-want +got):\n%s", diff)
	}
}

func TestCollect_RequestRules(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	key := "5d3c1b5e-2a4f-4e6b-8c7d-1e2f3a4b5c6d"
	a, err := f.svc.Collect(ctx, 1, f.wlc.ID, CollectInput{RequestKey: key, Dimensions: []string{DimClients}})
	if err != nil {
		t.Fatal(err)
	}
	if b, err := f.svc.Collect(ctx, 1, f.wlc.ID, CollectInput{RequestKey: key, Dimensions: []string{DimClients}}); err != nil || b.ID != a.ID {
		t.Fatalf("repeated key = %d, %v; want %d", b.ID, err, a.ID)
	}
	tests := []struct {
		name string
		id   int64
		in   CollectInput
		want error
	}{
		{"key reused for other content", f.wlc.ID, CollectInput{RequestKey: key, Dimensions: []string{DimRadios}}, ErrKeyReused},
		{"one active collection per controller", f.wlc.ID, CollectInput{}, ErrCollectionActive},
		{"switch is not a controller", f.sw.ID, CollectInput{}, ErrControllerNotFound},
		{"lldp needs APs", f.wlc.ID, CollectInput{Dimensions: []string{DimLLDP}}, ErrAPSelection},
		{"APs need lldp", f.wlc.ID, CollectInput{APNames: []string{"AP-LAB"}}, ErrAPSelection},
		{"unknown AP", f.wlc.ID, CollectInput{Dimensions: []string{DimLLDP}, APNames: []string{"AP-NONE"}}, ErrAPSelection},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := f.svc.Collect(ctx, 1, tt.id, tt.in); !errors.Is(err, tt.want) {
				t.Fatalf("Collect() = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestCollection_BusyControllerFails(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	if err := f.leases.Acquire(ctx, f.wlc.ID, "deploy.target:1", time.Minute); err != nil {
		t.Fatal(err)
	}
	c := f.collectNow(t, CollectInput{})
	if c.Status != CollectionFailed || c.ErrorCode != "device_busy" {
		t.Fatalf("collection on a busy controller = %s %s", c.Status, c.ErrorCode)
	}
	// The other holder's lease is untouched.
	if err := f.leases.Release(ctx, f.wlc.ID, "deploy.target:1", access.OutcomeKnown, ""); err != nil {
		t.Fatalf("other holder's lease: %v", err)
	}
}

func TestRunner_ScheduleAndRecover(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	if err := f.runner.RunSchedule(ctx); err != nil {
		t.Fatal(err)
	}
	if err := f.runner.RunSchedule(ctx); err != nil {
		t.Fatalf("second schedule with one queued: %v", err)
	}
	res, err := f.svc.Collections(ctx, f.wlc.ID, CollectionFilter{})
	if err != nil || res.Count != 1 || res.List[0].Trigger != TriggerScheduled {
		t.Fatalf("Collections() = %+v, %v", res, err)
	}
	old := time.Now().Add(-time.Hour)
	if err := f.db.Model(&Collection{}).Where("id = ?", res.List[0].ID).
		Updates(map[string]any{"status": CollectionRunning, "started_at": old}).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.runner.RunRecover(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := f.svc.Collection(ctx, f.wlc.ID, res.List[0].ID)
	if err != nil || got.Status != CollectionFailed || got.ErrorCode != "interrupted" {
		t.Fatalf("after recover = %+v, %v", got, err)
	}
	if n := len(f.runner.Schedule()); n != 1 {
		t.Errorf("Schedule() without interval = %d entries, want 1", n)
	}
}

func TestImport_PreviewAndCommit(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	f.collectNow(t, CollectInput{})
	table, err := f.svc.Export(ctx, f.wlc.ID, ExportAccessPoints, ResourceFilter{})
	if err != nil || len(table.Rows) != 2 {
		t.Fatalf("Export() = %+v, %v", table, err)
	}
	if _, err := f.svc.Export(ctx, f.wlc.ID, "nope", ResourceFilter{}); !errors.Is(err, ErrExportKind) {
		t.Fatalf("Export(nope) = %v", err)
	}
	lab, hall := f.apByName(t, "AP-LAB"), f.apByName(t, "AP-HALL")
	csv := "ID,版本,别名,备注\n" + id(lab.ID) + ",1,三楼,'-note\n" + id(hall.ID) + ",1,,\n"
	preview, err := f.svc.PreviewImport(ctx, ImportInput{Content: csv})
	want := ImportResult{Rows: 2, Changed: 1, Unchanged: 1, Errors: []ImportError{}}
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(want, preview); diff != "" {
		t.Errorf("PreviewImport() (-want +got):\n%s", diff)
	}
	stale := "id,version,alias\n" + id(lab.ID) + ",9,x\n"
	rejected, err := f.svc.CommitImport(ctx, 1, ImportInput{Content: stale})
	if err != nil || rejected.Committed || len(rejected.Errors) != 1 || rejected.Errors[0].Reason != "version_conflict" {
		t.Fatalf("CommitImport(stale) = %+v, %v", rejected, err)
	}
	done, err := f.svc.CommitImport(ctx, 1, ImportInput{Content: csv})
	if err != nil || !done.Committed {
		t.Fatalf("CommitImport() = %+v, %v", done, err)
	}
	got := f.apByName(t, "AP-LAB")
	if got.Alias != "三楼" || got.Notes != "-note" || got.Version != 2 {
		t.Fatalf("imported AP = %+v", got)
	}
	if _, err := f.svc.PreviewImport(ctx, ImportInput{Content: "alias\nx\n"}); !errors.Is(err, ErrImport) {
		t.Fatalf("PreviewImport(no id) = %v", err)
	}
}

func TestModels_MatchSchema(t *testing.T) {
	t.Parallel()
	db := dbtest.New(t)
	for _, m := range []any{&Collection{}, &Coverage{}, &AccessPoint{}, &Radio{}, &BSS{}, &Client{}} {
		stmt := &gorm.Statement{DB: db}
		if err := stmt.Parse(m); err != nil {
			t.Fatal(err)
		}
		cols, err := db.Migrator().ColumnTypes(m)
		if err != nil {
			t.Fatal(err)
		}
		have := map[string]bool{}
		for _, c := range cols {
			have[c.Name()] = true
		}
		for _, field := range stmt.Schema.Fields {
			if field.DBName != "" && !have[field.DBName] {
				t.Errorf("%s.%s does not exist", stmt.Schema.Table, field.DBName)
			}
		}
	}
}

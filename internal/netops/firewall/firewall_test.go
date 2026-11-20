package firewall_test

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/hibiken/asynq"
	"gorm.io/gorm"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/netops/firewall"
	"github.com/gatework/motor/internal/platform/database/dbtest"
)

// queue records enqueued tasks and cancellations.
type queue struct {
	mu        sync.Mutex
	tasks     []queued
	cancelled []string
}

type queued struct {
	typ string
	id  int64
}

func (q *queue) EnqueueContext(_ context.Context, t *asynq.Task, _ ...asynq.Option) (*asynq.TaskInfo, error) {
	var p struct{ ID int64 }
	if err := json.Unmarshal(t.Payload(), &p); err != nil {
		return nil, err
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.tasks = append(q.tasks, queued{t.Type(), p.ID})
	return &asynq.TaskInfo{}, nil
}

func (q *queue) CancelProcessing(id string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.cancelled = append(q.cancelled, id)
	return nil
}

func (q *queue) drain() []queued {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := q.tasks
	q.tasks = nil
	return out
}

type resolver struct{ db *gorm.DB }

func (r resolver) Resolve(ctx context.Context, id int64, _ access.Mode) (access.Target, error) {
	d, err := device.NewService(r.db).Get(ctx, id)
	if err != nil {
		return access.Target{}, err
	}
	return access.Target{Device: d, Profile: "juniper"}, nil
}

type session struct{ config string }

func (s session) RunningConfig(context.Context) (string, error) { return s.config, nil }

func (s session) Close() error { return nil }

type fixture struct {
	db      *gorm.DB
	q       *queue
	svc     *firewall.Service
	run     *firewall.Runner
	dev     device.Device
	config  string
	dialErr error
}

func setup(t *testing.T) *fixture {
	t.Helper()
	db := dbtest.New(t)
	b, err := os.ReadFile("testdata/srx.set")
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{db: db, q: &queue{}, config: string(b)}
	f.dev = device.Device{IP: "10.9.0.1", Name: "DC-FW01", Vendor: "Juniper", Model: "SRX300", Role: "firewall",
		Type: "firewall", Status: device.StatusActive, GroupSource: device.SourceAuto, ClassificationSource: device.SourceAuto, Version: 1}
	if err := db.Create(&f.dev).Error; err != nil {
		t.Fatal(err)
	}
	f.svc = firewall.NewService(db, f.q, f.q, device.NewService(db), firewall.Config{SnapshotDir: t.TempDir()})
	dial := func(context.Context, access.Target) (firewall.Session, error) {
		if f.dialErr != nil {
			return nil, f.dialErr
		}
		return session{config: f.config}, nil
	}
	f.run, err = firewall.NewRunner(f.svc, resolver{db: db}, access.NewLeases(db), dial, slog.New(slog.NewTextHandler(t.Output(), nil)))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// work processes every queued task.
func (f *fixture) work(t *testing.T) {
	t.Helper()
	for _, task := range f.q.drain() {
		if err := f.run.Process(t.Context(), task.typ, task.id); err != nil {
			t.Fatalf("process %s %d: %v", task.typ, task.id, err)
		}
	}
}

const (
	key1 = "6f1c7c7e-3b7e-4d55-9a37-0f0a2c1b1a01"
	key2 = "6f1c7c7e-3b7e-4d55-9a37-0f0a2c1b1a02"
	key3 = "6f1c7c7e-3b7e-4d55-9a37-0f0a2c1b1a03"
	key4 = "6f1c7c7e-3b7e-4d55-9a37-0f0a2c1b1a04"
	key5 = "6f1c7c7e-3b7e-4d55-9a37-0f0a2c1b1a05"
)

func TestDomains(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	d, err := f.svc.CreateDomain(ctx, firewall.DomainInput{Name: " lab "})
	if err != nil || d.Name != "lab" {
		t.Fatalf("CreateDomain() = %+v, %v", d, err)
	}
	if _, err := f.svc.CreateDomain(ctx, firewall.DomainInput{Name: "lab"}); !errors.Is(err, firewall.ErrDomainTaken) {
		t.Fatalf("duplicate CreateDomain() = %v", err)
	}
	if _, err := f.svc.UpdateDomain(ctx, d.ID, firewall.DomainInput{Name: "lab2", Version: 9}); !errors.Is(err, firewall.ErrConflict) {
		t.Fatalf("stale UpdateDomain() = %v", err)
	}
	d, err = f.svc.UpdateDomain(ctx, d.ID, firewall.DomainInput{Name: "lab2", Version: 1})
	if err != nil || d.Version != 2 {
		t.Fatalf("UpdateDomain() = %+v, %v", d, err)
	}
	if _, err := f.svc.CreateInstance(ctx, 1, firewall.InstanceInput{DeviceID: f.dev.ID, DomainID: d.ID}); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.DeleteDomain(ctx, d.ID, d.Version); !errors.Is(err, firewall.ErrDomainInUse) {
		t.Fatalf("DeleteDomain(in use) = %v", err)
	}
	list, err := f.svc.Domains(ctx)
	if err != nil || len(list) != 2 || !list[0].IsDefault || list[1].InstanceCount != 1 {
		t.Fatalf("Domains() = %+v, %v", list, err)
	}
	if err := f.svc.DeleteDomain(ctx, list[0].ID, list[0].Version); !errors.Is(err, firewall.ErrDomainDefault) {
		t.Fatalf("DeleteDomain(default) = %v", err)
	}
}

func TestInstanceAndImport(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	other := device.Device{IP: "10.9.0.2", Name: "SW1", Vendor: "Huawei", Status: device.StatusActive,
		GroupSource: device.SourceAuto, ClassificationSource: device.SourceAuto, Version: 1}
	if err := f.db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.CreateInstance(ctx, 1, firewall.InstanceInput{DeviceID: other.ID}); !errors.Is(err, firewall.ErrNotFirewall) {
		t.Fatalf("CreateInstance(switch) = %v", err)
	}
	inst, err := f.svc.CreateInstance(ctx, 1, firewall.InstanceInput{DeviceID: f.dev.ID})
	if err != nil || inst.Vendor != "srx" || inst.Name != "DC-FW01" {
		t.Fatalf("CreateInstance() = %+v, %v", inst, err)
	}
	if _, err := f.svc.CreateInstance(ctx, 1, firewall.InstanceInput{DeviceID: f.dev.ID}); !errors.Is(err, firewall.ErrInstanceTaken) {
		t.Fatalf("duplicate CreateInstance() = %v", err)
	}

	in := firewall.ImportInput{RequestKey: key1, Text: f.config, Filename: "fw.set", Complete: true}
	imp, err := f.svc.CreateImport(ctx, 1, inst.ID, in)
	if err != nil {
		t.Fatal(err)
	}
	again, err := f.svc.CreateImport(ctx, 1, inst.ID, in)
	if err != nil || again.ID != imp.ID {
		t.Fatalf("repeated CreateImport() = %+v, %v", again, err)
	}
	in.Filename = "other.set"
	if _, err := f.svc.CreateImport(ctx, 1, inst.ID, in); !errors.Is(err, firewall.ErrKeyReused) {
		t.Fatalf("reused key = %v", err)
	}
	f.work(t)
	imp, err = f.svc.Import(ctx, imp.ID)
	if err != nil || imp.Status != firewall.JobSucceeded || imp.SnapshotID == nil {
		t.Fatalf("Import() = %+v, %v", imp, err)
	}
	var stored firewall.Import
	if err := f.db.Select("source").Take(&stored, imp.ID).Error; err != nil || stored.Source != "" {
		t.Fatalf("source kept after import: %d bytes, %v", len(stored.Source), err)
	}
	view, err := f.svc.Instance(ctx, inst.ID)
	if err != nil || view.CurrentSnapshotID == nil || *view.CurrentSnapshotID != *imp.SnapshotID || view.DeviceIP != "10.9.0.1" {
		t.Fatalf("Instance() = %+v, %v", view, err)
	}
	checkBrowse(t, f, *imp.SnapshotID)
	checkSettings(t, f, inst.ID)

	cancelled, err := f.svc.CreateImport(ctx, 1, inst.ID, firewall.ImportInput{RequestKey: key2, Text: f.config})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.CancelImport(ctx, cancelled.ID); err != nil {
		t.Fatal(err)
	}
	f.work(t) // the claim is lost: nothing runs
	if got, _ := f.svc.Import(ctx, cancelled.ID); got.Status != firewall.JobCancelled {
		t.Fatalf("cancelled import = %+v", got)
	}
	if err := f.svc.CancelImport(ctx, cancelled.ID); !errors.Is(err, firewall.ErrNotCancellable) {
		t.Fatalf("CancelImport(final) = %v", err)
	}
	if err := f.svc.DeleteInstance(ctx, inst.ID, 99); !errors.Is(err, firewall.ErrConflict) {
		t.Fatalf("stale DeleteInstance() = %v", err)
	}
}

func checkBrowse(t *testing.T, f *fixture, snapshotID int64) {
	t.Helper()
	ctx := t.Context()
	snap, err := f.svc.Snapshot(ctx, snapshotID)
	if err != nil || !snap.Complete || snap.Vendor != "srx" {
		t.Fatalf("Snapshot() = %+v, %v", snap, err)
	}
	if _, err := f.svc.Objects(ctx, snapshotID, "widget", firewall.ObjectFilter{}); !errors.Is(err, firewall.ErrKind) {
		t.Fatalf("Objects(widget) = %v", err)
	}
	addrs, err := f.svc.Objects(ctx, snapshotID, firewall.KindAddress, firewall.ObjectFilter{Keyword: "web"})
	if err != nil || addrs.Count != 1 || addrs.List[0].Summary != "198.51.100.20" {
		t.Fatalf("Objects(address, web) = %+v, %v", addrs, err)
	}
	rules, err := f.svc.Objects(ctx, snapshotID, firewall.KindRule, firewall.ObjectFilter{})
	if err != nil || rules.Count == 0 {
		t.Fatalf("Objects(rule) = %+v, %v", rules, err)
	}
	var rule firewall.Object
	for _, r := range rules.List {
		if r.Name == "permit-web" {
			rule = r
		}
	}
	refs, err := f.svc.References(ctx, rule.ID)
	if err != nil {
		t.Fatal(err)
	}
	var roles []string
	for _, r := range refs.Uses {
		roles = append(roles, r.Role)
	}
	slices.Sort(roles)
	if diff := cmp.Diff([]string{"destination", "from_zone", "service", "source", "to_zone"}, roles); diff != "" {
		t.Errorf("rule references mismatch (-want +got):\n%s", diff)
	}
	used, err := f.svc.References(ctx, addrs.List[0].ID)
	if err != nil || len(used.UsedBy) != 1 || used.UsedBy[0].Object.ID != rule.ID {
		t.Fatalf("References(web) = %+v, %v", used, err)
	}
	detail, err := f.svc.Object(ctx, rule.ID)
	if err != nil || len(detail.Detail) == 0 {
		t.Fatalf("Object() = %+v, %v", detail, err)
	}
}

func checkSettings(t *testing.T, f *fixture, id int64) {
	t.Helper()
	ctx := t.Context()
	cov, err := f.svc.Coverage(ctx, id)
	if err != nil || cov.Origin != "all" || len(cov.Zones) != 2 {
		t.Fatalf("Coverage() = %+v, %v", cov, err)
	}
	if _, err := f.svc.SaveSettings(ctx, 1, id, firewall.Settings{ProtectedZones: []string{"dmz"}, Version: cov.Version}); !errors.Is(err, firewall.ErrZoneUnknown) {
		t.Fatalf("SaveSettings(unknown zone) = %v", err)
	}
	if _, err := f.svc.SaveSettings(ctx, 1, id, firewall.Settings{ProtectedNetworks: []string{"bad"}, Version: cov.Version}); !errors.Is(err, firewall.ErrNetworkInvalid) {
		t.Fatalf("SaveSettings(bad network) = %v", err)
	}
	cov, err = f.svc.SaveSettings(ctx, 1, id, firewall.Settings{ProtectedZones: []string{"inside"}, Version: cov.Version})
	if err != nil || cov.Origin != "zones" || !slices.Equal(cov.Networks, []string{"192.0.2.0/24"}) {
		t.Fatalf("SaveSettings() = %+v, %v", cov, err)
	}
	if _, err := f.svc.SaveSettings(ctx, 1, id, firewall.Settings{Version: 1}); !errors.Is(err, firewall.ErrConflict) {
		t.Fatalf("stale SaveSettings() = %v", err)
	}
}

func TestAnalysisAndDraft(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	inst, err := f.svc.CreateInstance(ctx, 1, firewall.InstanceInput{DeviceID: f.dev.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.CreateImport(ctx, 1, inst.ID, firewall.ImportInput{RequestKey: key1, Text: f.config, Complete: true}); err != nil {
		t.Fatal(err)
	}
	f.work(t)

	req, err := f.svc.CreateRequest(ctx, 7, firewall.RequestInput{Title: "web and ssh", Rows: []firewall.Row{
		{Key: "web", Source: "192.0.2.10", Destination: "198.51.100.20", Service: "443"},
		{Source: "192.0.2.10", Destination: "198.51.100.30", Service: "22"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Request(ctx, 8, req.ID); !errors.Is(err, firewall.ErrRequestNotFound) {
		t.Fatalf("Request(other user) = %v", err)
	}
	if _, err := f.svc.CreateAnalysis(ctx, 7, req.ID, firewall.AnalysisInput{RequestKey: key2, Version: 9}); !errors.Is(err, firewall.ErrConflict) {
		t.Fatalf("CreateAnalysis(stale) = %v", err)
	}
	a, err := f.svc.CreateAnalysis(ctx, 7, req.ID, firewall.AnalysisInput{RequestKey: key2, Version: req.Version})
	if err != nil {
		t.Fatal(err)
	}
	f.work(t)
	av, err := f.svc.Analysis(ctx, 7, a.ID)
	if err != nil || av.Status != firewall.JobSucceeded || av.Stale {
		t.Fatalf("Analysis() = %+v, %v", av, err)
	}
	var sum firewall.Summary
	if err := json.Unmarshal(av.Summary, &sum); err != nil || sum.Allowed != 1 || sum.Denied != 1 {
		t.Fatalf("summary = %+v, %v (%s)", sum, err, av.Result)
	}

	d, err := f.svc.CreateDraft(ctx, 7, firewall.DraftInput{RequestKey: key3, AnalysisID: a.ID, Title: "allow ssh"})
	if err != nil {
		t.Fatal(err)
	}
	f.work(t)
	dv, err := f.svc.Draft(ctx, 7, d.ID)
	if err != nil || dv.Status != firewall.JobSucceeded {
		t.Fatalf("Draft() = %+v, %v", dv, err)
	}
	var res firewall.DraftResult
	if err := json.Unmarshal(dv.Result, &res); err != nil || !res.Verified || len(res.Devices) != 1 || res.Devices[0].Inputs[0].RowKey != "r2" {
		t.Fatalf("draft result = %+v, %v", res, err)
	}
	if !slices.ContainsFunc(res.Devices[0].Plan.Commands, func(c string) bool { return strings.Contains(c, "then permit") }) {
		t.Fatalf("commands = %v", res.Devices[0].Plan.Commands)
	}
	dv, err = f.svc.UpdateDraft(ctx, 7, d.ID, firewall.DraftEdit{Title: "allow ssh v2", Notes: "reviewed", Version: dv.Version})
	if err != nil || dv.Notes != "reviewed" {
		t.Fatalf("UpdateDraft() = %+v, %v", dv, err)
	}
	dv, err = f.svc.Reanalyze(ctx, 7, d.ID, dv.Version)
	if err != nil || dv.Status != firewall.JobQueued {
		t.Fatalf("Reanalyze() = %+v, %v", dv, err)
	}
	if _, err := f.svc.Reanalyze(ctx, 7, d.ID, dv.Version); !errors.Is(err, firewall.ErrBusy) {
		t.Fatalf("Reanalyze(queued) = %v", err)
	}
	f.work(t)
	if dv, err = f.svc.Draft(ctx, 7, d.ID); err != nil || dv.Status != firewall.JobSucceeded {
		t.Fatalf("redesigned Draft() = %+v, %v", dv, err)
	}

	// A new capture changes the domain's snapshots: earlier results are stale.
	if _, err := f.svc.CreateCollection(ctx, 1, firewall.CollectionInput{RequestKey: key4, Kind: firewall.CollectCapture, InstanceIDs: []int64{inst.ID}}); err != nil {
		t.Fatal(err)
	}
	f.work(t)
	if av, err = f.svc.Analysis(ctx, 7, a.ID); err != nil || !av.Stale {
		t.Fatalf("Analysis() after capture = %+v, %v", av, err)
	}
	if err := f.svc.DeleteRequest(ctx, 7, req.ID, req.Version); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Draft(ctx, 7, d.ID); !errors.Is(err, firewall.ErrDraftNotFound) {
		t.Fatalf("Draft() after request delete = %v", err)
	}
}

func TestCollection(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	inst, err := f.svc.CreateInstance(ctx, 1, firewall.InstanceInput{DeviceID: f.dev.ID})
	if err != nil {
		t.Fatal(err)
	}
	c, err := f.svc.CreateCollection(ctx, 1, firewall.CollectionInput{RequestKey: key1, Kind: firewall.CollectCapture, InstanceIDs: []int64{inst.ID, inst.ID}})
	if err != nil || c.TargetCount != 1 {
		t.Fatalf("CreateCollection() = %+v, %v", c, err)
	}
	f.work(t)
	detail, err := f.svc.Collection(ctx, c.ID)
	if err != nil || detail.Status != firewall.CollectionSucceeded || detail.Targets[0].SnapshotID == nil {
		t.Fatalf("Collection() = %+v, %v", detail, err)
	}
	var leases int64
	if err := f.db.Model(&access.Lease{}).Count(&leases).Error; err != nil || leases != 0 {
		t.Fatalf("leases after collection = %d, %v", leases, err)
	}
	view, err := f.svc.Instance(ctx, inst.ID)
	if err != nil || view.CurrentSnapshotID == nil || *view.CurrentSnapshotID != *detail.Targets[0].SnapshotID {
		t.Fatalf("Instance() = %+v, %v", view, err)
	}

	f.dialErr = errors.New("refused")
	c, err = f.svc.CreateCollection(ctx, 1, firewall.CollectionInput{RequestKey: key2, Kind: firewall.CollectLoginTest, InstanceIDs: []int64{inst.ID}})
	if err != nil {
		t.Fatal(err)
	}
	f.work(t)
	if detail, err = f.svc.Collection(ctx, c.ID); err != nil || detail.Status != firewall.CollectionFailed ||
		detail.Targets[0].ErrorCode != "connection_failed" {
		t.Fatalf("failed Collection() = %+v, %v", detail, err)
	}

	c, err = f.svc.CreateCollection(ctx, 1, firewall.CollectionInput{RequestKey: key3, Kind: firewall.CollectLoginTest, InstanceIDs: []int64{inst.ID}})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.CancelCollection(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	f.work(t)
	if detail, err = f.svc.Collection(ctx, c.ID); err != nil || detail.Status != firewall.CollectionCancelled {
		t.Fatalf("cancelled Collection() = %+v, %v", detail, err)
	}
	if err := f.svc.CancelCollection(ctx, c.ID); !errors.Is(err, firewall.ErrNotCancellable) {
		t.Fatalf("CancelCollection(final) = %v", err)
	}
	if _, err := f.svc.CreateCollection(ctx, 1, firewall.CollectionInput{RequestKey: key5, Kind: firewall.CollectCapture, InstanceIDs: []int64{999}}); !errors.Is(err, firewall.ErrInstanceNotFound) {
		t.Fatalf("CreateCollection(missing) = %v", err)
	}
}

func TestModels_MatchSchema(t *testing.T) {
	t.Parallel()
	db := dbtest.New(t)
	for _, m := range firewall.Models() {
		stmt := &gorm.Statement{DB: db}
		if err := stmt.Parse(m); err != nil {
			t.Fatalf("parse %T: %v", m, err)
		}
		cols, err := db.Migrator().ColumnTypes(m)
		if err != nil {
			t.Fatalf("columns of %s: %v", stmt.Schema.Table, err)
		}
		have := map[string]bool{}
		for _, c := range cols {
			have[c.Name()] = true
		}
		if len(have) == 0 {
			t.Errorf("%T: table %s does not exist", m, stmt.Schema.Table)
		}
		for _, fl := range stmt.Schema.Fields {
			if fl.DBName != "" && !have[fl.DBName] {
				t.Errorf("%T: column %s.%s does not exist", m, stmt.Schema.Table, fl.DBName)
			}
		}
	}
}

func TestRecover(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	inst, err := f.svc.CreateInstance(ctx, 1, firewall.InstanceInput{DeviceID: f.dev.ID})
	if err != nil {
		t.Fatal(err)
	}
	c, err := f.svc.CreateCollection(ctx, 1, firewall.CollectionInput{RequestKey: key1, Kind: firewall.CollectLoginTest, InstanceIDs: []int64{inst.ID}})
	if err != nil {
		t.Fatal(err)
	}
	f.q.drain() // the task was lost
	if err := f.db.Model(&firewall.CollectionTarget{}).Where("collection_id = ?", c.ID).
		Updates(map[string]any{"status": firewall.TargetRunning, "started_at": gorm.Expr("now() - interval '1 hour'")}).Error; err != nil {
		t.Fatal(err)
	}
	imp, err := f.svc.CreateImport(ctx, 1, inst.ID, firewall.ImportInput{RequestKey: key2, Text: f.config})
	if err != nil {
		t.Fatal(err)
	}
	f.q.drain()
	if err := f.db.Model(&firewall.Import{}).Where("id = ?", imp.ID).
		Update("created_at", gorm.Expr("now() - interval '1 hour'")).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.run.Process(ctx, firewall.TypeRecover, 0); err != nil {
		t.Fatal(err)
	}
	detail, err := f.svc.Collection(ctx, c.ID)
	if err != nil || detail.Status != firewall.CollectionFailed || detail.Targets[0].ErrorCode != "worker_lost" {
		t.Fatalf("recovered Collection() = %+v, %v", detail, err)
	}
	if got := f.q.drain(); !slices.Contains(got, queued{firewall.TypeImport, imp.ID}) {
		t.Fatalf("requeued = %+v", got)
	}
}

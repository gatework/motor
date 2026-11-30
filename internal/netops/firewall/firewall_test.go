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
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/hibiken/asynq"
	"gorm.io/gorm"

	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/deploy"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/netops/firewall"
	"github.com/gatework/motor/internal/platform/database/dbtest"
	"github.com/gatework/motor/internal/platform/page"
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
	return access.Target{Device: d, Profile: "palo_alto"}, nil
}

type session struct{ config, prompt string }

func (s session) RunningConfig(context.Context) (string, error) { return s.config, nil }

func (s session) Prompt() string { return s.prompt }

func (s session) ReadCommand(context.Context, string) (string, error) { return "", nil }

func (s session) Close() error { return nil }

type fixture struct {
	db      *gorm.DB
	q       *queue
	svc     *firewall.Service
	run     *firewall.Runner
	dev     device.Device
	config  string
	dialErr error
	// prompts are the device prompts by device ID; they carry HA roles.
	prompts map[int64]string
}

func setup(t *testing.T) *fixture {
	t.Helper()
	db := dbtest.New(t)
	b, err := os.ReadFile("testdata/panos.set")
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{db: db, q: &queue{}, config: string(b), prompts: map[int64]string{}}
	f.dev = device.Device{IP: "10.9.0.1", Name: "DC-FW01", Vendor: "Palo Alto Networks", Model: "PA-3220", Role: "firewall",
		Type: "firewall", Status: device.StatusActive, GroupSource: device.SourceAuto, ClassificationSource: device.SourceAuto, Version: 1}
	if err := db.Create(&f.dev).Error; err != nil {
		t.Fatal(err)
	}
	f.svc = firewall.NewService(db, f.q, f.q, device.NewService(db), access.NewConnections(db, device.NewService(db), access.Config{}), firewall.Config{SnapshotDir: t.TempDir()})
	dial := func(_ context.Context, t access.Target) (firewall.Session, error) {
		if f.dialErr != nil {
			return nil, f.dialErr
		}
		return session{config: f.config, prompt: f.prompts[t.Device.ID]}, nil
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
	if err != nil || inst.Vendor != "paloalto" || inst.Name != "DC-FW01" {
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
	if err != nil || !snap.Complete || snap.Vendor != "paloalto" {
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

	// A standby member with the same policy never takes part in the
	// analysis or the design.
	backup := f.standby(t, *inst.ClusterID, "DC-FW02", "10.9.0.2")
	if _, err := f.svc.CreateImport(ctx, 1, backup.ID, firewall.ImportInput{
		RequestKey: key4, Text: f.config, Complete: true,
	}); err != nil {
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
	if !slices.ContainsFunc(res.Devices[0].Plan.Commands, func(c string) bool { return strings.Contains(c, "action allow") }) {
		t.Fatalf("commands = %v", res.Devices[0].Plan.Commands)
	}
	if _, err := f.run.ReviewedChange(ctx, 7, d.ID, dv.Version, inst.ID); !errors.Is(err, firewall.ErrNotActive) {
		t.Fatalf("write with unknown HA role: %v", err)
	}
	f.prompts[f.dev.ID], f.prompts[*backup.DeviceID] = "admin@fw01(active)>", "admin@fw02(passive)>"
	if _, err := f.svc.CreateCollection(ctx, 7, firewall.CollectionInput{Kind: firewall.CollectLoginTest, RequestKey: key1, InstanceIDs: []int64{inst.ID, backup.ID}}); err != nil {
		t.Fatal(err)
	}
	f.work(t)
	change, err := f.run.ReviewedChange(ctx, 7, d.ID, dv.Version, inst.ID)
	if err != nil {
		t.Fatalf("prepare verified change: %v", err)
	}
	if err = f.run.CheckConfiguration(ctx, change, f.config, false); err != nil {
		t.Fatalf("valid baseline: %v", err)
	}
	if err = f.run.CheckConfiguration(ctx, change, f.config+"set address drift ip-netmask 192.0.2.8/32\n", false); err == nil {
		t.Fatal("changed baseline accepted")
	}
	if err = f.run.CheckConfiguration(ctx, change, f.config, true); err == nil {
		t.Fatal("unchanged postimage accepted")
	}
	post := f.config + strings.Join(change.Commands, "\n") + "\n"
	if err = f.run.CheckConfiguration(ctx, change, post, true); err != nil {
		t.Fatalf("rendered postimage: %v commands=%q", err, change.Commands)
	}
	params, err := json.Marshal(change)
	if err != nil {
		t.Fatal(err)
	}
	deployments := deploy.NewService(f.db, nil, nil, resolver{f.db}, deploy.Config{Enabled: true, MaxTargets: 1, MaxScriptBytes: 65536})
	deployment, err := deployments.CreateManaged(ctx, 7, key5, "review SSH", deploy.ManagedPlan{Kind: "firewall-policy", DeviceID: change.DeviceID, Profile: "palo_alto", SourceID: d.ID, SourceVersion: dv.Version, Commands: change.Commands, Parameters: params})
	if err != nil || deployment.ApprovedBy != nil {
		t.Fatalf("review submission: %+v, %v", deployment, err)
	}
	now := time.Now()
	approval := deploy.Approval{Version: deployment.Version, WindowStart: now.Add(-time.Minute), WindowEnd: now.Add(time.Hour)}
	if _, err = deployments.Approve(ctx, 7, deployment.ID, approval); err == nil {
		t.Fatal("creator approved own change")
	}
	deployment, err = deployments.Approve(ctx, 8, deployment.ID, approval)
	if err != nil || deployment.ApprovedBy == nil || *deployment.ApprovedBy != 8 {
		t.Fatalf("independent approval: %+v, %v", deployment, err)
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
	f.config += "set address new-host ip-netmask 192.0.2.9\n"
	if _, err := f.svc.CreateCollection(ctx, 1, firewall.CollectionInput{RequestKey: key4, Kind: firewall.CollectCapture, InstanceIDs: []int64{inst.ID}}); err != nil {
		t.Fatal(err)
	}
	f.work(t)
	if av, err = f.svc.Analysis(ctx, 7, a.ID); err != nil || !av.Stale {
		t.Fatalf("Analysis() after capture = %+v, %v", av, err)
	}
	if _, err = f.run.ReviewedChange(ctx, 7, d.ID, dv.Version, inst.ID); err == nil {
		t.Fatal("stale draft was accepted")
	}
	if err := f.svc.DeleteRequest(ctx, 7, req.ID, req.Version); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Draft(ctx, 7, d.ID); !errors.Is(err, firewall.ErrDraftNotFound) {
		t.Fatalf("Draft() after request delete = %v", err)
	}
}

// standby adds an inventory firewall to a cluster as a standby member and
// returns its context.
func (f *fixture) standby(t *testing.T, clusterID int64, name, ip string) firewall.InstanceView {
	t.Helper()
	ctx := t.Context()
	dev := f.firewallDevice(t, name, ip)
	if _, err := f.svc.Discover(ctx); err != nil {
		t.Fatal(err)
	}
	a := f.applianceOf(t, dev.ID)
	c, err := f.svc.Cluster(ctx, clusterID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.AddMember(ctx, 1, clusterID, firewall.MemberInput{ApplianceID: a.ID, Version: c.Version}); err != nil {
		t.Fatal(err)
	}
	list, err := f.svc.Instances(ctx, firewall.InstanceFilter{DeviceID: dev.ID})
	if err != nil || len(list.List) != 1 || list.List[0].Role != firewall.RoleStandby {
		t.Fatalf("standby instance = %+v, %v", list, err)
	}
	return list.List[0]
}

func (f *fixture) firewallDevice(t *testing.T, name, ip string) device.Device {
	t.Helper()
	d := device.Device{IP: ip, Name: name, Vendor: "Palo Alto Networks", Model: "PA-3220", Role: "firewall", Type: "firewall",
		Status: device.StatusActive, GroupSource: device.SourceAuto, ClassificationSource: device.SourceAuto, Version: 1}
	if err := f.db.Create(&d).Error; err != nil {
		t.Fatal(err)
	}
	return d
}

func (f *fixture) applianceOf(t *testing.T, deviceID int64) firewall.ApplianceView {
	t.Helper()
	list, err := f.svc.Appliances(t.Context(), firewall.ApplianceFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range list.List {
		if a.DeviceID == deviceID {
			return a
		}
	}
	t.Fatalf("no appliance for device %d in %+v", deviceID, list.List)
	return firewall.ApplianceView{}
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

func TestOfflineLifecycle(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	inst, err := f.svc.CreateInstance(ctx, 1, firewall.InstanceInput{Name: "offline", Vendor: "paloalto"})
	if err != nil || inst.DeviceID != nil {
		t.Fatalf("create offline instance: %+v, %v", inst, err)
	}
	if _, err := f.svc.CreateCollection(ctx, 1, firewall.CollectionInput{Kind: firewall.CollectCapture, RequestKey: key1, InstanceIDs: []int64{inst.ID}}); !errors.Is(err, firewall.ErrOfflineInstance) {
		t.Fatalf("offline collection: %v", err)
	}
	imp, err := f.svc.CreateImport(ctx, 1, inst.ID, firewall.ImportInput{RequestKey: key1, Text: f.config + "\nset address unused-demo ip-netmask 203.0.113.11/32\n", Complete: true})
	if err != nil {
		t.Fatal(err)
	}
	f.work(t)
	imp, err = f.svc.Import(ctx, imp.ID)
	if err != nil || imp.SnapshotID == nil {
		t.Fatalf("import result: %+v, %v", imp, err)
	}
	snapshotID := *imp.SnapshotID
	snapshots, err := f.svc.Snapshots(ctx, inst.ID, page.Query{})
	if err != nil || len(snapshots.List) != 1 || !snapshots.List[0].Current {
		t.Fatalf("current snapshot: %+v, %v", snapshots, err)
	}
	coverage, err := f.svc.Coverage(ctx, inst.ID)
	if err != nil || len(coverage.Zones) == 0 {
		t.Fatalf("offline coverage: %+v, %v", coverage, err)
	}
	zone := coverage.Zones[0].ID
	bound, err := f.svc.SaveSettings(ctx, 1, inst.ID, firewall.Settings{
		Version: coverage.Version, ProtectedZones: []string{zone},
		ZoneBindings: map[string][]string{zone: {"203.0.113.0/24"}},
	})
	if err != nil || !slices.Contains(bound.Zones[0].BoundNetworks, "203.0.113.0/24") ||
		!slices.Contains(bound.Networks, "203.0.113.0/24") {
		t.Fatalf("zone binding not reflected in protection: %+v, %v", bound, err)
	}

	reviewInput := firewall.LifecycleInput{RequestKey: key2, Kind: "convergence"}
	review, err := f.svc.CreateLifecycleJob(ctx, 1, snapshotID, reviewInput)
	if err != nil {
		t.Fatal(err)
	}
	repeated, err := f.svc.CreateLifecycleJob(ctx, 1, snapshotID, reviewInput)
	if err != nil || repeated.ID != review.ID {
		t.Fatalf("repeat review: %+v, %v", repeated, err)
	}
	migration, err := f.svc.CreateLifecycleJob(ctx, 1, snapshotID, firewall.LifecycleInput{
		RequestKey: key3, Kind: "migration", TargetVendor: "hillstone",
	})
	if err != nil {
		t.Fatal(err)
	}
	f.work(t)
	review, err = f.svc.LifecycleJob(ctx, 1, review.ID)
	if err != nil || review.Status != firewall.JobSucceeded || !strings.Contains(string(review.Result), `"baseline"`) {
		t.Fatalf("review: %+v, %v", review, err)
	}
	if _, err := f.svc.LifecycleJob(ctx, 2, review.ID); err == nil {
		t.Fatal("another operator can read a private review")
	}
	var report struct {
		Review struct {
			Findings []struct {
				ID   string
				Tier string
			}
		}
	}
	if err := json.Unmarshal(review.Result, &report); err != nil {
		t.Fatal(err)
	}
	cleanupInput := firewall.LifecycleInput{RequestKey: key4, Kind: "cleanup", ReviewID: review.ID}
	for _, finding := range report.Review.Findings {
		if finding.Tier == "safe" {
			cleanupInput.FindingIDs = []string{finding.ID}
			break
		}
	}
	if len(cleanupInput.FindingIDs) == 0 {
		t.Fatal("fixture has no safe finding")
	}
	cleanup, err := f.svc.CreateLifecycleJob(ctx, 1, snapshotID, cleanupInput)
	if err != nil {
		t.Fatal(err)
	}
	f.work(t)
	cleanup, err = f.svc.LifecycleJob(ctx, 1, cleanup.ID)
	if err != nil || cleanup.Status != firewall.JobSucceeded {
		t.Fatalf("cleanup: %+v, %v", cleanup, err)
	}
	var proof struct {
		Verified bool
		Script   struct {
			Commands []string
			Rollback []string
		}
	}
	if err := json.Unmarshal(cleanup.Result, &proof); err != nil || !proof.Verified ||
		!slices.Contains(proof.Script.Commands, "delete address unused-demo") || len(proof.Script.Rollback) == 0 {
		t.Fatalf("cleanup proof or rollback: %+v, %v", proof, err)
	}
	migration, err = f.svc.LifecycleJob(ctx, 1, migration.ID)
	if err != nil || migration.Status != firewall.JobSucceeded || !strings.Contains(string(migration.Result), `"fidelity"`) {
		t.Fatalf("migration: %+v, %v", migration, err)
	}
}

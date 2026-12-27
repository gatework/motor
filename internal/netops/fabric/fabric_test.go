package fabric_test

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/hibiken/asynq"
	"gorm.io/gorm"

	fabricdevice "github.com/gatework/fabric/device"
	"github.com/gatework/motor/internal/netops/access"
	"github.com/gatework/motor/internal/netops/assurance"
	"github.com/gatework/motor/internal/netops/device"
	"github.com/gatework/motor/internal/netops/fabric"
	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/database/dbtest"
	"github.com/gatework/netops/v2/evidence"
)

const gateway = "10.10.0.1/24"

// resolver resolves inventory devices as ready NX-OS targets.
type resolver struct{ devices *device.Service }

func (r resolver) Resolve(ctx context.Context, id int64, _ access.Mode) (access.Target, error) {
	d, err := r.devices.Get(ctx, id)
	if err != nil {
		return access.Target{}, err
	}
	return access.Target{Device: d, Profile: "cisco_nxos"}, nil
}

// queue records enqueued tasks.
type queue struct {
	mu    sync.Mutex
	types []string
}

func (q *queue) EnqueueContext(_ context.Context, t *asynq.Task, _ ...asynq.Option) (*asynq.TaskInfo, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.types = append(q.types, t.Type())
	return &asynq.TaskInfo{}, nil
}

func allowOperator(context.Context, int64, string) (bool, error) { return true, nil }

type canceller struct{}

func (canceller) CancelProcessing(string) error { return nil }

// network is a set of fake NX-OS devices keyed by IP. A device answers
// "show running-config" with its configuration. Per-device responses override
// the healthy runtime fixtures, including after ExecuteScript applies a write.
type network struct {
	mu      sync.Mutex
	configs map[string]string
	shows   map[string]map[string]string
	writes  map[string]func(string) string
	execErr error
}

type session struct {
	net *network
	ip  string
}

func (s session) Show(_ context.Context, command string) (string, error) {
	s.net.mu.Lock()
	defer s.net.mu.Unlock()
	if body, ok := s.net.shows[s.ip][command]; ok {
		return body, nil
	}
	if command == "show running-config" {
		return s.net.configs[s.ip], nil
	}
	return healthyRuntime[command], nil
}

var healthyRuntime = map[string]string{
	"show nve peers": `Interface Peer-IP State LearnType Uptime Router-Mac
--------- ------- -----
nve1 10.0.1.200 Up CP 1d n/a
`,
	"show nve vni": `Interface VNI Multicast-group State Mode Type [BD/VRF] Flags
--------- -------- ----------------- ----- ---- ------------------ -----
nve1 10010 UnicastBGP Up CP L2 [10] SA
`,
	"show interface brief": `Ethernet        VLAN    Type Mode   Status  Reason                 Speed     Port
Interface                                                                    Ch #
--------------------------------------------------------------------------------
Eth1/1          10      eth  access up      none                      10G(D) --
`,
	"show bgp l2vpn evpn summary": `BGP summary information for VRF default, address family L2VPN EVPN
BGP router identifier 10.0.0.11, local AS number 65001
BGP table version is 41223920, L2VPN EVPN config peers 1, capable peers 1
Neighbor V AS MsgRcvd MsgSent TblVer InQ OutQ Up/Down State/PfxRcd
10.0.0.1 4 65001 8523629 274406 41223920 0 0 27w0d 2212
`,
	"show ip ospf neighbors": `OSPF Process ID 10 VRF default
Total number of neighbors: 1
Neighbor ID Pri State Up Time Address Interface
10.0.0.1 1 FULL/ - 27w1d 10.1.0.2 Eth1/49
`,
	"show port-channel summary": `Group Port-       Type     Protocol  Member Ports
      Channel
--------------------------------------------------------------------------------
10    Po10(SU)    Eth      LACP      Eth1/1(P) Eth1/2(P)
`,
	"show vpc brief": `vPC domain id                     : 10
Peer status                       : peer adjacency formed ok
vPC keep-alive status             : peer is alive
Configuration consistency status  : success
Per-vlan consistency status       : success
Type-2 consistency status         : success
vPC role                          : primary
Number of vPCs configured         : 1
Virtual-peerlink mode             : Enabled
vPC Peer-link status
id    Port   Status Active vlans
--    ----   ------ -------------------------------------------------
1     Po100  up     1,10
vPC status
Id    Port          Status Consistency Reason                Active vlans
--    ------------  ------ ----------- ------                ---------------
10    Po10          up     success     success               10
`,
}

func (s session) ExecuteScript(_ context.Context, script access.Script) (access.Result, error) {
	s.net.mu.Lock()
	defer s.net.mu.Unlock()
	if s.net.execErr != nil {
		return access.Result{}, s.net.execErr
	}
	if w := s.net.writes[s.ip]; w != nil {
		s.net.configs[s.ip] = w(s.net.configs[s.ip])
	}
	res := access.Result{Accepted: len(script)}
	for _, cmd := range script {
		res.Attempts = append(res.Attempts, access.Attempt{Command: cmd.Text, Written: len(cmd.Text) + 1, Complete: true})
	}
	return res, nil
}

func (n *network) dial(ctx context.Context, t access.Target, run func(context.Context, fabric.Conversation) error) error {
	return run(ctx, session{net: n, ip: t.Device.IP})
}

type fixture struct {
	db     *gorm.DB
	svc    *fabric.Service
	runner *fabric.Runner
	leases *access.Leases
	net    *network
	fabric fabric.Fabric
	leaf   map[string]device.Device // by name
}

func setup(t *testing.T, changesEnabled bool) fixture {
	t.Helper()
	db := dbtest.New(t)
	ctx := t.Context()
	f := fixture{db: db, leases: access.NewLeases(db), leaf: map[string]device.Device{},
		net: &network{shows: map[string]map[string]string{}, configs: map[string]string{}, writes: map[string]func(string) string{}}}
	for i, name := range []string{"SZX9-LEF01", "SZX9-LEF02", "SZX9-LEF03"} {
		d := device.Device{IP: "10.9.0." + string(rune('1'+i)), Name: name, Vendor: "cisco", OS: "nx-os",
			Role: "leaf_switch", Type: "switch", Status: device.StatusActive,
			GroupSource: device.SourceAuto, ClassificationSource: device.SourceManual, Version: 1}
		if err := db.Create(&d).Error; err != nil {
			t.Fatal(err)
		}
		f.leaf[name] = d
	}
	f.net.configs["10.9.0.1"] = fabric.LeafConfig("SZX9-LEF01", gateway, true)
	f.net.configs["10.9.0.2"] = fabric.LeafConfig("SZX9-LEF02", "", true)
	f.net.configs["10.9.0.3"] = fabric.LeafConfig("SZX9-LEF03", gateway, true)
	devices := device.NewService(db)
	f.svc = fabric.NewService(db, &queue{}, canceller{}, devices, resolver{devices: devices},
		fabric.Config{ChangesEnabled: changesEnabled, DeviceTimeout: time.Minute})
	f.svc.SetAssurance(assurance.New(db, nil, nil, assurance.Config{}), allowOperator)
	f.runner = fabric.NewRunner(f.svc, f.leases, f.net.dial, slog.New(slog.DiscardHandler))
	var err error
	f.fabric, err = f.svc.Create(ctx, 1, fabric.Input{Code: "SZX9", Name: "深圳九区", RuntimeMinutes: 5, ConfigMinutes: 30})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.SaveRules(ctx, 1, fabric.RulesInput{Version: 1, Rules: []fabric.RuleInput{
		{FabricID: f.fabric.ID, Pattern: "^szx9-", Enabled: true},
	}}); err != nil {
		t.Fatal(err)
	}
	return f
}

func setupOwned(t *testing.T, enabled bool) fixture {
	t.Helper()
	f := setup(t, enabled)
	for _, name := range []string{"SZX9-LEF02", "SZX9-LEF03"} {
		if _, err := f.svc.SetMember(t.Context(), 1, f.leaf[name].ID, fabric.MemberInput{Version: 1, Source: fabric.SourceManual, FabricID: &f.fabric.ID, ExecutionOwner: "motor"}); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f fixture) collect(t *testing.T, key string) fabric.CollectionDetail {
	t.Helper()
	c, err := f.svc.RequestCollection(t.Context(), 1, f.fabric.ID, fabric.CollectionInput{RequestKey: key, Mode: fabric.ModeConfiguration})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.runner.RunCollection(t.Context(), c.ID); err != nil {
		t.Fatal(err)
	}
	got, err := f.svc.Collection(t.Context(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func (f fixture) gatewaySpec(targets ...string) fabric.ChangeSpec {
	spec := fabric.ChangeSpec{SourceDeviceID: f.leaf["SZX9-LEF01"].ID, Kind: "svi_gateway_add", VNI: 10010}
	for _, n := range targets {
		spec.TargetDeviceIDs = append(spec.TargetDeviceIDs, f.leaf[n].ID)
	}
	return spec
}

func TestMembership(t *testing.T) {
	t.Parallel()
	f := setup(t, false)
	ctx := t.Context()
	members, err := f.svc.Members(ctx, fabric.MemberFilter{FabricID: f.fabric.ID})
	if err != nil || members.Count != 3 {
		t.Fatalf("Members() = %d, %v; want 3 matched leaves", members.Count, err)
	}
	other, err := f.svc.Create(ctx, 1, fabric.Input{Code: "LAB", Name: "Lab", RuntimeMinutes: 5, ConfigMinutes: 30})
	if err != nil {
		t.Fatal(err)
	}
	preview, err := f.svc.PreviewRules(ctx, fabric.PreviewInput{Rules: []fabric.RuleInput{
		{FabricID: f.fabric.ID, Pattern: "^szx9-", Enabled: true},
		{FabricID: other.ID, Pattern: "lef03$", Enabled: true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(map[fabric.MemberStatus]int{fabric.StatusMatched: 2, fabric.StatusConflict: 1}, preview.Counts); diff != "" {
		t.Fatalf("preview counts (-want +got):\n%s", diff)
	}
	if _, err := f.svc.PreviewRules(ctx, fabric.PreviewInput{Rules: []fabric.RuleInput{{FabricID: f.fabric.ID, Pattern: "(", Enabled: true}}}); !errors.Is(err, fabric.ErrRuleInvalid) {
		t.Fatalf("PreviewRules(bad pattern) = %v, want ErrRuleInvalid", err)
	}
	if _, err := f.svc.SaveRules(ctx, 1, fabric.RulesInput{Version: 1}); !errors.Is(err, fabric.ErrRulesConflict) {
		t.Fatalf("SaveRules(stale version) = %v, want ErrRulesConflict", err)
	}

	lef3 := f.leaf["SZX9-LEF03"]
	cur := members.List[2]
	pinned, err := f.svc.SetMember(ctx, 1, lef3.ID, fabric.MemberInput{Version: cur.Version, Source: fabric.SourceManual, FabricID: &other.ID})
	if err != nil || pinned.Status != fabric.StatusManual || *pinned.FabricID != other.ID {
		t.Fatalf("SetMember(manual) = %+v, %v", pinned, err)
	}
	if err := f.svc.ApplyRules(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.SetMember(ctx, 1, lef3.ID, fabric.MemberInput{Version: cur.Version, Source: fabric.SourceAuto}); !errors.Is(err, fabric.ErrMemberConflict) {
		t.Fatalf("SetMember(stale) = %v, want ErrMemberConflict", err)
	}
	back, err := f.svc.SetMember(ctx, 1, lef3.ID, fabric.MemberInput{Version: pinned.Version, Source: fabric.SourceAuto})
	if err != nil || back.Status != fabric.StatusMatched || *back.FabricID != f.fabric.ID {
		t.Fatalf("SetMember(auto) = %+v, %v; want the manual pin kept by ApplyRules and released here", back, err)
	}
	if err := f.svc.Delete(ctx, f.fabric.ID, f.fabric.Version); !errors.Is(err, fabric.ErrInUse) {
		t.Fatalf("Delete(fabric with rules) = %v, want ErrInUse", err)
	}
}

func TestCollection_StoresEvidenceAndAssesses(t *testing.T) {
	t.Parallel()
	f := setup(t, false)
	ctx := t.Context()
	got := f.collect(t, "6c1f0f8e-0b6f-4b1e-9d55-2f2b0f1c9a01")
	if got.Status != fabric.CollectionSucceeded || got.CompleteCount != 3 {
		t.Fatalf("collection = %s with %d complete; want succeeded with 3", got.Status, got.CompleteCount)
	}
	for _, target := range got.Targets {
		if len(target.Capacity) != 2 || target.Capacity[0].Name != "VLAN" || target.Capacity[0].Used < 1 || target.Capacity[0].Total != 0 {
			t.Fatalf("configuration-only capacity = %+v", target.Capacity)
		}
	}
	if err := f.leases.Acquire(ctx, f.leaf["SZX9-LEF02"].ID, "probe", time.Minute); err != nil {
		t.Fatalf("device after collection: Acquire() = %v, want the read lease released", err)
	}
	if err := f.leases.Release(ctx, f.leaf["SZX9-LEF02"].ID, "probe", access.OutcomeKnown, ""); err != nil {
		t.Fatal(err)
	}
	nodes, err := f.svc.Nodes(ctx, f.fabric.ID)
	if err != nil || len(nodes) != 3 || nodes[0].Role != "leaf" || nodes[0].Coverage["configuration"] != "complete" {
		t.Fatalf("Nodes() = %+v, %v", nodes, err)
	}
	seg, err := f.svc.Segments(ctx, f.fabric.ID)
	if err != nil || len(seg.Segments) != 1 || seg.Segments[0].VNI != 10010 || seg.Segments[0].Consistent == nil || *seg.Segments[0].Consistent {
		t.Fatalf("Segments() = %+v, %v; want VNI 10010 inconsistent (LEF02 lacks the gateway)", seg, err)
	}
	f.collect(t, "6c1f0f8e-0b6f-4b1e-9d55-2f2b0f1c9a02")
	history, err := f.svc.Assessments(ctx, f.fabric.ID, fabric.Filter{}.Query)
	if err != nil || history.Count != 1 {
		t.Fatalf("Assessments() = %d, %v; want one: an identical result is not repeated", history.Count, err)
	}
	if history.List[0].ObservedCount != 3 || history.List[0].MemberCount != 3 {
		t.Fatalf("assessment = %+v", history.List[0])
	}
	findings, err := f.svc.Findings(ctx, f.fabric.ID, fabric.FindingFilter{AssessmentID: history.List[0].ID})
	if err != nil || len(findings.List) == 0 {
		t.Fatalf("findings = %+v, %v", findings, err)
	}
	picked := fabric.FindingFilter{FindingID: findings.List[0].ID}
	result, err := f.svc.Findings(ctx, f.fabric.ID, picked)
	if err != nil || result.Count != 1 || result.List[0].ID != picked.FindingID {
		t.Fatalf("finding by ID = %+v, %v", result, err)
	}
	result, err = f.svc.Findings(ctx, f.fabric.ID+1, picked)
	if err != nil || result.Count != 0 {
		t.Fatalf("foreign fabric lookup = %+v, %v", result, err)
	}
	if _, err := f.svc.RequestCollection(ctx, 1, f.fabric.ID, fabric.CollectionInput{
		RequestKey: "6c1f0f8e-0b6f-4b1e-9d55-2f2b0f1c9a01", Mode: fabric.ModeAll,
	}); !errors.Is(err, fabric.ErrKeyReused) {
		t.Fatalf("RequestCollection(reused key) = %v, want ErrKeyReused", err)
	}
}

func TestChange_Candidates(t *testing.T) {
	t.Parallel()
	f := setupOwned(t, false)
	summary, err := f.svc.Get(t.Context(), f.fabric.ID)
	if err != nil || summary.Roles["leaf"] != 3 || len(summary.ChangeKinds) != 3 {
		t.Fatalf("Get(fabric) = %+v, %v", summary, err)
	}
	acl := summary.ChangeKinds[2]
	if acl.Kind != "svi_acl" || acl.Available || acl.Reason != "acl_verification_unsupported" {
		t.Fatalf("ACL change capability = %+v", acl)
	}
	f.collect(t, "7c1f0f8e-0b6f-4b1e-9d55-2f2b0f1c9a01")
	got, err := f.svc.ChangeCandidates(t.Context(), f.fabric.ID, f.gatewaySpec())
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Ready) != 1 || got.Ready[0].DeviceID != f.leaf["SZX9-LEF02"].ID || len(got.Unchanged) != 1 || len(got.Blocked) != 0 {
		t.Fatalf("ChangeCandidates() = %+v; want LEF02 ready and LEF03 unchanged", got)
	}
	empty := f.gatewaySpec()
	empty.TargetDeviceIDs = []int64{}
	if _, err := f.svc.ChangeCandidates(t.Context(), f.fabric.ID, empty); !errors.Is(err, fabric.ErrTargets) {
		t.Fatalf("ChangeCandidates(empty targets) = %v, want ErrTargets", err)
	}
	if _, err := f.svc.CreateChange(t.Context(), 1, f.fabric.ID, fabric.ChangeInput{
		ChangeSpec: f.gatewaySpec("SZX9-LEF02", "SZX9-LEF03"), RequestKey: "7c1f0f8e-0b6f-4b1e-9d55-2f2b0f1c9a02",
	}); !errors.Is(err, fabric.ErrTargetsNotReady) {
		t.Fatalf("CreateChange(with an unchanged target) = %v, want ErrTargetsNotReady", err)
	}
}

func TestOwnerRequiredForMotorPlan(t *testing.T) {
	t.Parallel()
	f := setup(t, true)
	f.collect(t, "739e8540-5d29-4604-958a-b4ace9e50cca")
	got, err := f.svc.ChangeCandidates(t.Context(), f.fabric.ID, f.gatewaySpec("SZX9-LEF02"))
	if err != nil || len(got.Blocked) != 1 || got.Blocked[0].Reason != "execution_owner_required" || len(got.Ready) != 0 {
		t.Fatalf("automatic assignment allowed a write: %+v, %v", got, err)
	}
}

func TestCloseFailureRetainsReadback(t *testing.T) {
	t.Parallel()
	f := setupOwned(t, true)
	id := queueBatch(t, f)
	first := f.leaf["SZX9-LEF02"]
	writes := 0
	f.net.writes[first.IP] = func(cfg string) string {
		writes++
		return strings.Replace(cfg, "  vrf member tenant\n", "  vrf member tenant\n  ip address "+gateway+"\n", 1)
	}
	dial := func(ctx context.Context, tgt access.Target, run func(context.Context, fabric.Conversation) error) error {
		if err := f.net.dial(ctx, tgt, run); err != nil {
			return err
		}
		if tgt.Device.ID == first.ID && writes > 0 {
			return errors.New("close unconfirmed")
		}
		return nil
	}
	f.runner = fabric.NewRunner(f.svc, f.leases, dial, slog.New(slog.DiscardHandler))
	got := runBatch(t, f, id)
	tg := got.Targets[0]
	if !tg.Verified || tg.RuntimeResult != assurance.Pass || tg.BusinessResult != "not_checked" ||
		tg.Status != fabric.ChangeTargetUncertain || tg.ErrorCode != "close_unconfirmed" || got.Status != fabric.ChangeUncertain || got.Targets[1].Attempted || writes != 1 {
		t.Fatalf("unexpected settlement: %s %s verified=%v runtime=%s business=%s writes=%d", got.Status, tg.ErrorCode, tg.Verified, tg.RuntimeResult, tg.BusinessResult, writes)
	}
	if err := f.leases.Acquire(t.Context(), first.ID, "probe", time.Minute); !errors.Is(err, access.ErrQuarantined) {
		t.Fatalf("uncertain write not quarantined: %v", err)
	}
}

func TestChange_Execution(t *testing.T) {
	t.Parallel()
	applied := func(c string) string {
		return strings.Replace(c, "  vrf member tenant\n", "  vrf member tenant\n  ip address "+gateway+"\n", 1)
	}
	tests := []struct {
		name       string
		write      func(string) string
		drift      bool
		execErr    error
		want       fabric.ChangeTargetStatus
		wantChange fabric.ChangeStatus
		quarantine bool
	}{
		{"applied and verified", applied, false, nil, fabric.ChangeTargetSucceeded, fabric.ChangeSucceeded, false},
		{"configuration drifted since preview", applied, true, nil, fabric.ChangeTargetFailed, fabric.ChangeFailed, false},
		{"write fails before any byte", applied, false, errors.New("refused"), fabric.ChangeTargetFailed, fabric.ChangeFailed, false},
		{"readback does not show the change", nil, false, nil, fabric.ChangeTargetUncertain, fabric.ChangeUncertain, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := setupOwned(t, true)
			ctx := t.Context()
			f.collect(t, "8c1f0f8e-0b6f-4b1e-9d55-2f2b0f1c9a01")
			ch, err := f.svc.CreateChange(ctx, 1, f.fabric.ID, fabric.ChangeInput{
				ChangeSpec: f.gatewaySpec("SZX9-LEF02"), RequestKey: "8c1f0f8e-0b6f-4b1e-9d55-2f2b0f1c9a02",
			})
			if err != nil {
				t.Fatal(err)
			}
			if ch.Status != fabric.ChangeDraft || len(ch.Targets) != 1 || ch.Targets[0].Commands[2] != "ip address "+gateway {
				t.Fatalf("CreateChange() = %+v", ch)
			}
			ip := f.leaf["SZX9-LEF02"].IP
			f.net.writes[ip], f.net.execErr = tt.write, tt.execErr
			if tt.drift {
				f.net.configs[ip] = strings.Replace(f.net.configs[ip], "SZX9-LEF02", "SZX9-LEF02B", 1)
			}
			reviewed, err := f.svc.ApproveChange(ctx, 2, ch.ID, fabric.Review{Version: ch.Version, WindowStart: time.Now().Add(-time.Hour), WindowEnd: time.Now().Add(time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			if err := f.svc.ExecuteChange(ctx, 1, ch.ID, reviewed.Version); err != nil {
				t.Fatal(err)
			}
			if err := f.runner.RunChange(ctx, ch.ID); err != nil {
				t.Fatal(err)
			}
			got, err := f.svc.Change(ctx, ch.ID)
			if err != nil {
				t.Fatal(err)
			}
			tg := got.Targets[0]
			if tg.Status != tt.want || got.Status != tt.wantChange {
				t.Fatalf("target %s (%s), change %s; want %s, %s", tg.Status, tg.ErrorCode, got.Status, tt.want, tt.wantChange)
			}
			if tg.Attempted == tt.drift {
				t.Fatalf("attempted = %t with drift %t: the write intent must follow the drift check", tg.Attempted, tt.drift)
			}
			err = f.leases.Acquire(ctx, tg.DeviceID, "probe", time.Minute)
			if tt.quarantine != errors.Is(err, access.ErrQuarantined) || (!tt.quarantine && err != nil) {
				t.Fatalf("device after %s: Acquire() = %v, quarantine expected %t", tt.name, err, tt.quarantine)
			}
		})
	}
}

func TestChange_LegacyPlanRequiresNewPreview(t *testing.T) {
	t.Parallel()
	f := setupOwned(t, true)
	ctx := t.Context()
	f.collect(t, "8c1f0f8e-0b6f-4b1e-9d55-2f2b0f1c9a01")
	ch, err := f.svc.CreateChange(ctx, 1, f.fabric.ID, fabric.ChangeInput{
		ChangeSpec: f.gatewaySpec("SZX9-LEF02"), RequestKey: "8c1f0f8e-0b6f-4b1e-9d55-2f2b0f1c9a02",
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	review := fabric.Review{Version: ch.Version, WindowStart: now.Add(-time.Hour), WindowEnd: now.Add(time.Hour)}
	approved, err := f.svc.ApproveChange(ctx, 2, ch.ID, review)
	if err != nil {
		t.Fatal(err)
	}
	const oldPlan = `{"schema_version":2,"platform":"cisco_nxos","changes":{}}`
	if err := f.db.WithContext(ctx).Model(&fabric.ChangeTarget{}).Where("change_id = ?", ch.ID).
		Updates(map[string]any{"plan": oldPlan, "plan_sha256": string(evidence.DigestString(oldPlan))}).Error; err != nil {
		t.Fatal(err)
	}
	review.Version = approved.Version
	_, err = f.svc.ApproveChange(ctx, 2, ch.ID, review)
	if e, ok := errors.AsType[*apperr.Error](err); !ok || e.Reason != "fabric.plan_unavailable" {
		t.Fatalf("ApproveChange(legacy) = %v", err)
	}
	err = f.svc.ExecuteChange(ctx, 1, ch.ID, approved.Version)
	if e, ok := errors.AsType[*apperr.Error](err); !ok || e.Reason != "fabric.plan_unavailable" {
		t.Fatalf("ExecuteChange(legacy) = %v", err)
	}
	// A task queued before the deployment still must fail without a write.
	if err := f.db.WithContext(ctx).Model(&fabric.Change{}).Where("id = ?", ch.ID).
		Update("status", fabric.ChangeQueued).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.runner.RunChange(ctx, ch.ID); err != nil {
		t.Fatal(err)
	}
	got, err := f.svc.Change(ctx, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	target := got.Targets[0]
	if got.Status != fabric.ChangeFailed || target.Attempted || target.ErrorCode != "plan_invalid" || len(target.Receipts) != 0 {
		t.Fatalf("legacy change = %s, target = %+v", got.Status, target)
	}
}

func TestCollection_LegacyEvidenceRequiresRecollection(t *testing.T) {
	t.Parallel()
	f := setup(t, false)
	ctx := t.Context()
	d := f.leaf["SZX9-LEF01"]
	now := time.Now()
	old := fabric.Observation{DeviceID: d.ID, Dimension: "configuration", Status: "complete", AttemptStatus: "complete",
		ObservedAt: now, AttemptedAt: now, Data: json.RawMessage(`{"status":"complete","records":[{}]}`)}
	if err := f.db.WithContext(ctx).Create(&old).Error; err != nil {
		t.Fatal(err)
	}
	a := fabric.Assessment{FabricID: f.fabric.ID, ResultHash: "legacy", Complete: true, Highest: "high",
		Counts: map[string]int{"high": 1}, Skipped: json.RawMessage("[]"), CreatedAt: now, CheckedAt: now}
	if err := f.db.WithContext(ctx).Create(&a).Error; err != nil {
		t.Fatal(err)
	}
	finding := fabric.Finding{AssessmentID: a.ID, DeviceID: &d.ID, Scope: "device", Severity: "high", Data: json.RawMessage("{}")}
	if err := f.db.WithContext(ctx).Create(&finding).Error; err != nil {
		t.Fatal(err)
	}
	nodes, err := f.svc.Nodes(ctx, f.fabric.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		if n.DeviceID == d.ID && (n.Coverage["configuration"] != "missing" || n.ObservedAt != nil || len(n.Counts) != 0) {
			t.Fatalf("legacy node = %+v", n)
		}
	}
	active, err := f.svc.Findings(ctx, f.fabric.ID, fabric.FindingFilter{})
	if err != nil || active.Count != 0 {
		t.Fatalf("current findings for legacy assessment = %d, %v", active.Count, err)
	}
	history, err := f.svc.Findings(ctx, f.fabric.ID, fabric.FindingFilter{AssessmentID: a.ID})
	if err != nil || history.Count != 1 {
		t.Fatalf("historical findings = %d, %v", history.Count, err)
	}
}

func TestChange_ApprovalExpiresWhileQueued(t *testing.T) {
	t.Parallel()
	f := setupOwned(t, true)
	ctx := t.Context()
	f.collect(t, "8c1f0f8e-0b6f-4b1e-9d55-2f2b0f1c9a01")
	ch, err := f.svc.CreateChange(ctx, 1, f.fabric.ID, fabric.ChangeInput{
		ChangeSpec: f.gatewaySpec("SZX9-LEF02"), RequestKey: "8c1f0f8e-0b6f-4b1e-9d55-2f2b0f1c9a02",
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	review := fabric.Review{Version: ch.Version, WindowStart: now.Add(-time.Hour), WindowEnd: now.Add(time.Hour)}
	approved, err := f.svc.ApproveChange(ctx, 2, ch.ID, review)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.ExecuteChange(ctx, 1, ch.ID, approved.Version); err != nil {
		t.Fatal(err)
	}
	if err := f.db.WithContext(ctx).Model(&fabric.Change{}).Where("id = ?", ch.ID).
		Update("window_end", now.Add(-time.Minute)).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.runner.RunChange(ctx, ch.ID); err != nil {
		t.Fatal(err)
	}
	got, err := f.svc.Change(ctx, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	target := got.Targets[0]
	if got.Status != fabric.ChangeCancelled || target.Attempted || target.ErrorCode != "approval_window_closed" {
		t.Fatalf("change = %s, target = %+v", got.Status, target)
	}
}

func TestChange_RequiresEnabledAndStopsAfterFailure(t *testing.T) {
	t.Parallel()
	f := setupOwned(t, false)
	ctx := t.Context()
	f.net.configs["10.9.0.3"] = fabric.LeafConfig("SZX9-LEF03", "", true)
	f.collect(t, "9c1f0f8e-0b6f-4b1e-9d55-2f2b0f1c9a01")
	ch, err := f.svc.CreateChange(ctx, 1, f.fabric.ID, fabric.ChangeInput{
		ChangeSpec: f.gatewaySpec("SZX9-LEF02", "SZX9-LEF03"), RequestKey: "9c1f0f8e-0b6f-4b1e-9d55-2f2b0f1c9a02",
	})
	if err != nil {
		t.Fatal(err)
	}
	target := ch.Targets[0]
	if id, err := f.svc.ChangeForTarget(ctx, target.DeviceID, target.ID); err != nil || id != ch.ID {
		t.Fatalf("source change = %d, %v", id, err)
	}
	if _, err := f.svc.ChangeForTarget(ctx, ch.Targets[1].DeviceID, target.ID); !errors.Is(err, fabric.ErrChangeNotFound) {
		t.Fatalf("mismatched target device = %v", err)
	}
	if err := f.svc.ExecuteChange(ctx, 1, ch.ID, ch.Version); !errors.Is(err, fabric.ErrChangesDisabled) {
		t.Fatalf("ExecuteChange(disabled) = %v, want ErrChangesDisabled", err)
	}
	devices := device.NewService(f.db)
	enabled := fabric.NewService(f.db, &queue{}, canceller{}, devices, resolver{devices: devices},
		fabric.Config{ChangesEnabled: true, DeviceTimeout: time.Minute})
	enabled.SetAssurance(assurance.New(f.db, nil, nil, assurance.Config{}), allowOperator)
	runner := fabric.NewRunner(enabled, f.leases, f.net.dial, slog.New(slog.DiscardHandler))
	f.net.execErr = errors.New("refused") // nothing written: the first target fails cleanly
	reviewed, err := enabled.ApproveChange(ctx, 2, ch.ID, fabric.Review{Version: ch.Version, WindowStart: time.Now().Add(-time.Hour), WindowEnd: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := enabled.ExecuteChange(ctx, 1, ch.ID, reviewed.Version); err != nil {
		t.Fatal(err)
	}
	if err := enabled.ExecuteChange(ctx, 1, ch.ID, ch.Version+1); !errors.Is(err, fabric.ErrChangeNotDraft) {
		t.Fatalf("ExecuteChange(twice) = %v, want ErrChangeNotDraft", err)
	}
	if err := runner.RunChange(ctx, ch.ID); err != nil {
		t.Fatal(err)
	}
	got, err := enabled.Change(ctx, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	statuses := []fabric.ChangeTargetStatus{got.Targets[0].Status, got.Targets[1].Status}
	if diff := cmp.Diff([]fabric.ChangeTargetStatus{fabric.ChangeTargetFailed, fabric.ChangeTargetCancelled}, statuses); diff != "" {
		t.Fatalf("target statuses (-want +got):\n%s", diff)
	}
	if err := enabled.CancelChange(ctx, 1, ch.ID); !errors.Is(err, fabric.ErrChangeNotCancellable) {
		t.Fatalf("CancelChange(finished) = %v, want ErrChangeNotCancellable", err)
	}
}

func TestEndpoints_RejectsPartialKeyword(t *testing.T) {
	t.Parallel()
	f := setup(t, false)
	res, err := f.svc.Endpoints(t.Context(), fabric.EndpointFilter{Keyword: "10.10.0.0/16"})
	if err != nil || res.Count != 0 {
		t.Fatalf("Endpoints(no evidence) = %d, %v", res.Count, err)
	}
	if _, err := f.svc.Endpoints(t.Context(), fabric.EndpointFilter{Keyword: "LEF"}); !errors.Is(err, fabric.ErrEndpointKeyword) {
		t.Fatalf("Endpoints(name) = %v, want ErrEndpointKeyword", err)
	}
}

func TestEndpoints_MatchesMACAcrossDimensions(t *testing.T) {
	t.Parallel()
	f := setup(t, false)
	collected := f.collect(t, "942cdf77-e52a-40ac-a989-44769ab50736")
	target := collected.Targets[0]
	now := time.Now()
	rows := []fabric.Observation{
		{Dimension: string(fabricdevice.DimMACs), Data: json.RawMessage(`{"format":1,"facts":[{"mac":"0050.56BF.12AB","port":"Eth1/1"}]}`)},
		{Dimension: string(fabricdevice.DimL2Routes), Data: json.RawMessage(`{"format":1,"facts":[{"mac":"00:50:56:bf:12:ab"}]}`)},
		{Dimension: string(fabricdevice.DimMACIPs), Data: json.RawMessage(`{"format":1,"facts":[{"mac":"00-50-56-bf-12-ab","ip":"192.0.2.20"}]}`)},
	}
	for i := range rows {
		rows[i].DeviceID, rows[i].FabricID = target.DeviceID, f.fabric.ID
		rows[i].MemberGeneration, rows[i].IdentityGeneration = target.MemberGeneration, target.IdentityGeneration
		rows[i].CollectionID, rows[i].AttemptCollectionID = &collected.ID, &collected.ID
		rows[i].Status, rows[i].AttemptStatus = "complete", "complete"
		rows[i].ObservedAt, rows[i].AttemptedAt = now, now
	}
	if err := f.db.Create(&rows).Error; err != nil {
		t.Fatal(err)
	}
	out, err := f.svc.Endpoints(t.Context(), fabric.EndpointFilter{Keyword: "00:50:56:BF:12:AB", FabricID: f.fabric.ID})
	if err != nil || out.Count != 3 || len(out.List) != 3 {
		t.Fatalf("endpoint matches = %+v, %v", out, err)
	}
	sources := map[string]bool{}
	for _, e := range out.List {
		if e.MAC != "0050.56bf.12ab" || e.DeviceID != rows[0].DeviceID || e.Evidence != "complete" {
			t.Fatalf("endpoint evidence = %+v", e)
		}
		sources[e.Source] = true
	}
	want := map[string]bool{"mac_addresses": true, "l2route_macs": true, "l2route_mac_ips": true}
	if diff := cmp.Diff(want, sources); diff != "" {
		t.Fatalf("endpoint sources (-want +got):\n%s", diff)
	}
}

func TestSchedule_QueuesDueCollections(t *testing.T) {
	t.Parallel()
	f := setup(t, false)
	ctx := t.Context()
	in := fabric.Input{Code: f.fabric.Code, Name: f.fabric.Name, CollectionEnabled: true, RuntimeMinutes: 5, ConfigMinutes: 30, Version: f.fabric.Version}
	if _, err := f.svc.Update(ctx, 1, f.fabric.ID, in); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := f.runner.RunSchedule(ctx); err != nil {
			t.Fatal(err)
		}
	}
	list, err := f.svc.Collections(ctx, f.fabric.ID, fabric.Filter{}.Query)
	if err != nil || list.Count != 1 || list.List[0].Mode != fabric.ModeAll || list.List[0].Trigger != fabric.TriggerScheduled {
		t.Fatalf("Collections() = %+v, %v; want one scheduled full collection", list, err)
	}
	if err := f.runner.RunRecover(ctx); err != nil {
		t.Fatal(err)
	}
}

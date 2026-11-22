package firewall

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/hibiken/asynq"
	"gorm.io/gorm"

	fm "github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
	"github.com/gatework/firemon/vendors/hillstone"
	"github.com/gatework/firemon/vendors/paloalto"

	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/page"
)

// DraftInput designs a draft from an analysis, optionally only for some
// rows.
type DraftInput struct {
	RequestKey string   `json:"requestKey" binding:"required,uuid"`
	AnalysisID int64    `json:"analysisId" binding:"required,gt=0"`
	Title      string   `json:"title" binding:"required,max=200"`
	RowKeys    []string `json:"rowKeys" binding:"max=1000"`
}

// DraftEdit changes a draft's title and notes at its version.
type DraftEdit struct {
	Title   string `json:"title" binding:"required,max=200"`
	Notes   string `json:"notes" binding:"max=10000"`
	Version int64  `json:"version" binding:"required,gt=0"`
}

// DraftView is a draft and whether its snapshots have changed since it was
// designed.
type DraftView struct {
	Draft

	Stale bool `json:"stale"`
}

// DraftResult is the designed change, per firewall.
type DraftResult struct {
	Devices []DraftDevice `json:"devices"`
	Issues  []DraftIssue  `json:"issues"`
	// Verified means every gap got a proven plan or was already covered.
	Verified bool `json:"verified"`
}

// DraftDevice is the change proposed for one firewall.
type DraftDevice struct {
	Revision     string       `json:"revision"`
	InstanceID   int64        `json:"instanceId"`
	InstanceName string       `json:"instanceName"`
	SnapshotID   int64        `json:"snapshotId"`
	Inputs       []DraftGap   `json:"inputs"`
	Plan         *DraftPlan   `json:"plan,omitempty"`
	Changes      []ChangeView `json:"changes"`
}

// DraftGap is one requested flow and what the design did with it:
// accepted, covered (already permitted), rejected or pending review.
type DraftGap struct {
	RowKey      string   `json:"rowKey"`
	FromZone    string   `json:"fromZone"`
	ToZone      string   `json:"toZone"`
	Traffic     []string `json:"traffic"`
	Disposition string   `json:"disposition"`
}

// DraftPlan is a proven, renderable change. Commands are for review only.
type DraftPlan struct {
	Rollback []string `json:"rollback"`
	Verified bool     `json:"verified"`
	Proof    Proof    `json:"proof"`
	Cost     Cost     `json:"cost"`
	Commands []string `json:"commands"`
}

// ChangeView is one structural change of a plan.
type ChangeView struct {
	Kind         string   `json:"kind"`
	Rule         string   `json:"rule"`
	Sources      []string `json:"sources"`
	Destinations []string `json:"destinations"`
	Services     []string `json:"services"`
}

// DraftIssue is something the design could not establish.
type DraftIssue struct {
	Issue

	RowKey string `json:"rowKey"`
}

// Proof binds target and outside-intent verification to the archived and simulated configurations.
type Proof struct {
	BaseDigest       string `json:"baseDigest"`
	ResultDigest     string `json:"resultDigest"`
	TargetSatisfied  bool   `json:"targetSatisfied"`
	OutsidePreserved bool   `json:"outsidePreserved"`
	NATUnchanged     bool   `json:"natUnchanged"`
}

// Cost counts the rule and object changes in a verified plan.
type Cost struct {
	NewRules      int `json:"newRules"`
	ModifiedRules int `json:"modifiedRules"`
	NewObjects    int `json:"newObjects"`
}

// CreateDraft queues the design of a draft from one of the actor's
// succeeded analyses.
func (s *Service) CreateDraft(ctx context.Context, actor int64, in DraftInput) (Draft, error) {
	a, err := s.analysis(ctx, actor, in.AnalysisID)
	if err != nil {
		return Draft{}, err
	}
	if a.Status != JobSucceeded {
		return Draft{}, ErrAnalysisNotReady
	}
	keys := uniqueSorted(in.RowKeys)
	hash := hashOf(struct {
		Analysis int64
		Title    string
		Keys     []string
	}{in.AnalysisID, in.Title, keys})
	if p, err := prior[Draft](ctx, s.db, actor, in.RequestKey, hash); err != nil || p != nil {
		return deref(p), err
	}
	d := Draft{
		AnalysisID: a.ID, Title: strings.TrimSpace(in.Title), RowKeys: keys, Status: JobQueued,
		RequestKey: in.RequestKey, PayloadHash: hash, Basis: json.RawMessage("{}"), Version: 1, CreatedBy: actor,
	}
	if err := s.db.WithContext(ctx).Create(&d).Error; err != nil {
		return Draft{}, writeError(err, ErrKeyReused, ErrAnalysisNotFound, "create draft")
	}
	if err := s.enqueue(ctx, draftTask(d.ID, d.Version)); err != nil {
		return Draft{}, err
	}
	return d, nil
}

// Drafts returns one page of the actor's drafts, newest first.
func (s *Service) Drafts(ctx context.Context, actor int64, q page.Query) (page.Result[Draft], error) {
	res, err := database.Paginate[Draft](s.db.WithContext(ctx).Model(&Draft{}).Omit("result").
		Where("created_by = ?", actor).Order("id DESC"), q)
	if err != nil {
		return page.Result[Draft]{}, fmt.Errorf("firewall: list drafts: %w", err)
	}
	return res, nil
}

// Draft returns one of the actor's drafts with its result.
func (s *Service) Draft(ctx context.Context, actor, id int64) (DraftView, error) {
	d, err := s.draft(ctx, s.db, actor, id)
	if err != nil {
		return DraftView{}, err
	}
	var a Analysis
	if err := s.db.WithContext(ctx).Select("domain_id").Take(&a, d.AnalysisID).Error; err != nil {
		return DraftView{}, fmt.Errorf("firewall: draft domain: %w", err)
	}
	stale, err := s.stale(ctx, a.DomainID, d.Basis, d.Status)
	if err != nil {
		return DraftView{}, err
	}
	return DraftView{Draft: d, Stale: stale}, nil
}

// UpdateDraft edits a draft's title and notes at its version.
func (s *Service) UpdateDraft(ctx context.Context, actor, id int64, in DraftEdit) (DraftView, error) {
	if _, err := s.draft(ctx, s.db, actor, id); err != nil {
		return DraftView{}, err
	}
	res := s.db.WithContext(ctx).Model(&Draft{}).Where("id = ? AND created_by = ? AND version = ?", id, actor, in.Version).
		Updates(map[string]any{
			"title": strings.TrimSpace(in.Title), "notes": in.Notes,
			"version": gorm.Expr("version + 1"), "updated_at": s.now(),
		})
	if err := database.Affected(res, ErrConflict); err != nil {
		return DraftView{}, err
	}
	return s.Draft(ctx, actor, id)
}

// Reanalyze designs a finished draft again against the current snapshots.
func (s *Service) Reanalyze(ctx context.Context, actor, id, version int64) (DraftView, error) {
	if _, err := s.draft(ctx, s.db, actor, id); err != nil {
		return DraftView{}, err
	}
	res := s.db.WithContext(ctx).Model(&Draft{}).
		Where("id = ? AND created_by = ? AND version = ? AND status IN ?", id, actor, version,
			[]JobStatus{JobSucceeded, JobFailed, JobCancelled}).
		Updates(map[string]any{
			"status": JobQueued, "result": nil, "error_code": "", "started_at": nil, "finished_at": nil,
			"version": gorm.Expr("version + 1"), "updated_at": s.now(),
		})
	if err := database.Affected(res, ErrBusy.WithMessage("草稿正在设计或已被修改，请刷新后重试")); err != nil {
		return DraftView{}, err
	}
	if err := s.enqueue(ctx, draftTask(id, version+1)); err != nil {
		return DraftView{}, err
	}
	return s.Draft(ctx, actor, id)
}

// CancelDraft cancels a queued design or interrupts a running one.
func (s *Service) CancelDraft(ctx context.Context, actor, id int64) error {
	d, err := s.draft(ctx, s.db, actor, id)
	if err != nil {
		return err
	}
	return s.cancelJob(ctx, &Draft{}, id, draftTask(id, d.Version).taskID)
}

func (s *Service) draft(ctx context.Context, db *gorm.DB, actor, id int64) (Draft, error) {
	var d Draft
	if err := db.WithContext(ctx).Take(&d, "id = ? AND created_by = ?", id, actor).Error; err != nil {
		return Draft{}, notFound(err, ErrDraftNotFound, "load draft")
	}
	return d, nil
}

func (r *Runner) designTask(ctx context.Context, t *asynq.Task) error {
	id, err := decode(t)
	if err != nil {
		return err
	}
	ok, err := r.claimJob(ctx, &Draft{}, id)
	if err != nil || !ok {
		return err
	}
	set, runErr := r.design(ctx, id)
	return r.finishJob(ctx, &Draft{}, id, runErr, set)
}

// design plans the analysis gaps the draft selects against the current
// snapshots of the analysis' domain.
func (r *Runner) design(ctx context.Context, id int64) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(ctx, r.svc.cfg.AnalysisTimeout)
	defer cancel()
	var d Draft
	if err := r.svc.db.WithContext(ctx).Take(&d, id).Error; err != nil {
		return nil, notFound(err, ErrDraftNotFound, "load draft")
	}
	var a Analysis
	if err := r.svc.db.WithContext(ctx).Take(&a, d.AnalysisID).Error; err != nil {
		return nil, notFound(err, ErrAnalysisNotFound, "load analysis")
	}
	// A re-design derives gaps from the same version of the saved request
	// against today's immutable snapshots, never from a stale path.
	req, err := r.svc.request(ctx, r.svc.db, a.CreatedBy, a.RequestID)
	if err != nil {
		return nil, err
	}
	if req.Version != a.RequestVersion {
		return nil, ErrConflict
	}
	rows, err := decodeRows(req.Rows)
	if err != nil {
		return nil, err
	}
	if len(d.RowKeys) > 0 {
		rows = slices.DeleteFunc(rows, func(r Row) bool { return !slices.Contains(d.RowKeys, r.Key) })
	}
	if len(rows) == 0 {
		return nil, ErrRows
	}
	inv, err := r.inventory(ctx, a.DomainID)
	if err != nil {
		return nil, err
	}
	results, gaps, err := evaluateRows(ctx, rows, inv)
	if err != nil {
		return nil, err
	}
	if len(gaps) > maxBatchRows {
		return nil, ErrRows
	}
	result, err := designRows(ctx, results, gaps, inv, r.svc.now())
	if err != nil {
		return nil, err
	}
	return map[string]any{"basis": mustJSON(inv.snapshotBasis()), "result": mustJSON(result)}, nil
}

func designRows(ctx context.Context, rows []RowResult, gaps []designInput, inv *inventory, at time.Time) (DraftResult, error) {
	result := DraftResult{Devices: []DraftDevice{}, Issues: []DraftIssue{}, Verified: true}
	for _, r := range rows {
		if r.Verdict == VerdictUnknown || r.Verdict == VerdictInvalid || r.Verdict == VerdictUnlocated || len(r.Issues) > 0 {
			result.Verified = false
			result.Issues = append(result.Issues, DraftIssue{RowKey: r.Key, Stage: "design", Code: "request_not_proven"})
		}
	}
	for _, cluster := range inv.native.Clusters() {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		id := instanceOf(inv.native.Primary(cluster))
		var inputs []designInput
		for _, g := range gaps {
			if g.InstanceID == id {
				inputs = append(inputs, g)
			}
		}
		if len(inputs) == 0 {
			continue
		}
		base := inv.native.Firewall(cluster)
		dev := DraftDevice{InstanceID: id, InstanceName: inv.names[id], SnapshotID: inv.basis[id], Revision: inv.revisions[id], Inputs: []DraftGap{}, Changes: []ChangeView{}}
		err := planGaps(ctx, &dev, base, inputs, at)
		if err != nil {
			if ctx.Err() != nil {
				return result, ctx.Err()
			}
			result.Verified = false
			result.Issues = append(result.Issues, DraftIssue{InstanceID: id, Stage: "design", Code: "plan_unverified"})
		}
		result.Devices = append(result.Devices, dev)
	}
	return result, nil
}
func planGaps(ctx context.Context, dev *DraftDevice, base *fm.Firewall, gaps []designInput, at time.Time) error {
	current := base
	opts := design.Options{Now: func() time.Time { return at }, Capabilities: hillstone.Capabilities()}
	if base.Vendor() == fm.VendorPaloAlto {
		opts.Naming = paloalto.Naming()
		opts.Capabilities = paloalto.Capabilities()
	}
	var plans []*design.Plan
	var intents []design.Intent
	for _, g := range gaps {
		if err := ctx.Err(); err != nil {
			return err
		}
		in, gap, err := parseDesignGap(g)
		if err != nil {
			return err
		}
		intents = append(intents, in)
		p, err := design.New(current, opts).Plan(in)
		if err != nil {
			return err
		}
		if p.Status == design.StatusNoChange {
			gap.Disposition = "covered"
			dev.Inputs = append(dev.Inputs, gap)
			continue
		}
		if !p.Verified || p.Status != design.StatusChange {
			dev.Inputs = append(dev.Inputs, gap)
			return fmt.Errorf("firewall: unverified plan: %s", p.Status)
		}
		cfg := current.Config()
		if err := design.Apply(cfg, p.Changes); err != nil {
			return err
		}
		current, err = fm.Compile(cfg)
		if err != nil {
			return err
		}
		plans = append(plans, p)
		gap.Disposition = "accepted"
		dev.Inputs = append(dev.Inputs, gap)
	}
	if len(plans) == 0 {
		return nil
	}
	merged := design.Merge(plans...)
	if err := verifyMergedPlan(base, current, merged, intents, at); err != nil {
		return err
	}
	script, err := renderPlan(base.Vendor(), merged)
	if err != nil {
		return err
	}
	plan := DraftPlan{Verified: true, Commands: script.Commands, Rollback: script.Rollback, Proof: Proof{base.Fingerprint(), current.Fingerprint(), true, true, true}}
	return describePlan(dev, merged, plan)
}

func renderPlan(vendor fm.Vendor, plan *design.Plan) (design.Script, error) {
	switch vendor {
	case fm.VendorHillstone:
		return (hillstone.Renderer{}).Render(plan)
	case fm.VendorPaloAlto:
		return (paloalto.Renderer{}).Render(plan)
	case fm.VendorUnset:
		return design.Script{}, ErrVendor
	default:
		return design.Script{}, ErrVendor
	}
}

func parseDesignGap(g designInput) (design.Intent, DraftGap, error) {
	src, err := traffic.ParseAddressSet(g.Source)
	if err != nil {
		return design.Intent{}, DraftGap{}, err
	}
	dst, err := traffic.ParseAddressSet(g.Destination)
	if err != nil {
		return design.Intent{}, DraftGap{}, err
	}
	svc, err := traffic.ParseServiceSet(g.Service)
	if err != nil {
		return design.Intent{}, DraftGap{}, err
	}
	in := design.Intent{Src: src, Dst: dst, Service: svc, FromZone: g.FromZone, ToZone: g.ToZone}
	gap := DraftGap{RowKey: g.RowKey, FromZone: g.FromZone, ToZone: g.ToZone, Traffic: []string{(traffic.Space{Src: src, Dst: dst, Service: svc}).String()}, Disposition: "rejected"}
	return in, gap, nil
}

func verifyMergedPlan(base, current *fm.Firewall, merged *design.Plan, intents []design.Intent, at time.Time) error {
	// Each plan proved its own narrow change against the preceding simulated
	// configuration. Replay the merged changes on the archived baseline and
	// requery every gap to verify that later edits preserved earlier permits.
	replay := base.Config()
	if err := design.Apply(replay, merged.Changes); err != nil {
		return err
	}
	final, err := fm.Compile(replay)
	if err != nil {
		return err
	}
	if final.Fingerprint() != current.Fingerprint() {
		return fmt.Errorf("firewall: combined plan replay differs")
	}
	for _, mode := range []query.ScheduleMode{query.ScheduleAt, query.ScheduleNeverActive, query.ScheduleAlwaysActive} {
		engine := query.New(final, query.Options{Now: func() time.Time { return at }, Schedules: mode})
		for _, in := range intents {
			r, err := engine.Query(query.Request{Src: in.Src, Dst: in.Dst, Service: in.Service, FromZone: in.FromZone, ToZone: in.ToZone, At: at})
			if err != nil || r.Verdict != query.VerdictAllowed || r.Incomplete || r.ZonesNeeded || !r.Unrouted.IsEmpty() {
				return fmt.Errorf("firewall: combined access verification failed")
			}
		}
	}
	if !sameNAT(base, current) {
		return fmt.Errorf("firewall: NAT changed")
	}
	return nil
}

func describePlan(dev *DraftDevice, merged *design.Plan, plan DraftPlan) error {
	for _, c := range merged.Changes {
		v := ChangeView{Sources: []string{}, Destinations: []string{}, Services: []string{}}
		switch ch := c.(type) {
		case design.AddRule:
			v.Kind, v.Rule = "create_rule", ch.Rule.ID
			for _, a := range ch.Rule.Source {
				v.Sources = append(v.Sources, a.String())
			}
			for _, a := range ch.Rule.Destination {
				v.Destinations = append(v.Destinations, a.String())
			}
			v.Services = append(v.Services, ch.Rule.Services...)
			plan.Cost.NewRules++
		case design.ExtendRule:
			v.Kind, v.Rule = "append_members", ch.RuleID
			switch ch.Field.String() {
			case "source":
				v.Sources = ch.Names
			case "destination":
				v.Destinations = ch.Names
			case "service":
				v.Services = ch.Names
			}
			plan.Cost.ModifiedRules++
		case design.AddAddress, design.AddService, design.AddAddressGroup, design.AddServiceGroup:
			v.Kind = "create_object"
			v.Rule = c.String()
			plan.Cost.NewObjects++
		default:
			return fmt.Errorf("firewall: unrecognized access plan change %T", c)
		}
		dev.Changes = append(dev.Changes, v)
	}
	dev.Plan = &plan
	return nil
}

// sameNAT compares declarations, effective match and translation sets. A
// change to an address object used by NAT would otherwise be invisible.
func sameNAT(a, b *fm.Firewall) bool {
	ar, br := a.NATRules(), b.NATRules()
	as, bs := a.StaticNATs(), b.StaticNATs()
	if len(ar) != len(br) || len(as) != len(bs) {
		return false
	}
	for i, r := range ar {
		o := br[i]
		if !reflect.DeepEqual(r.Spec(), o.Spec()) || !r.Match().Equal(o.Match()) || !r.Bound().Equal(o.Bound()) || !slices.Equal(r.Issues(), o.Issues()) {
			return false
		}
		for _, side := range []fm.NATKind{fm.NATKindSource, fm.NATKindDestination} {
			if !r.Translated(side).Equal(o.Translated(side)) {
				return false
			}
		}
	}
	for i, r := range as {
		if o := bs[i]; !reflect.DeepEqual(r.Spec(), o.Spec()) || !r.Real().Equal(o.Real()) || !r.Mapped().Equal(o.Mapped()) || !slices.Equal(r.Issues(), o.Issues()) {
			return false
		}
	}
	return true
}

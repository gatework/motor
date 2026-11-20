package firewall

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/hibiken/asynq"
	"gorm.io/gorm"

	fm "github.com/gatework/firemon"
	"github.com/gatework/firemon/flow"
	"github.com/gatework/firemon/operations"
	"github.com/gatework/firemon/plan"
	"github.com/gatework/firemon/policy"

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
	Verified bool       `json:"verified"`
	Proof    plan.Proof `json:"proof"`
	Cost     plan.Cost  `json:"cost"`
	Commands []string   `json:"commands"`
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

var changeKinds = map[plan.ChangeKind]string{
	plan.AppendMembers: "append_members", plan.CreateRule: "create_rule", plan.RemoveRule: "remove_rule",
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
	var inputs []designInput
	if len(a.DesignInputs) > 0 {
		if err := json.Unmarshal(a.DesignInputs, &inputs); err != nil {
			return nil, fmt.Errorf("firewall: decode design inputs: %w", err)
		}
	}
	if len(d.RowKeys) > 0 {
		inputs = slices.DeleteFunc(inputs, func(in designInput) bool { return !slices.Contains(d.RowKeys, in.RowKey) })
	}
	if len(inputs) > maxBatchRows {
		return nil, ErrRows.WithMessage(fmt.Sprintf("一次最多设计 %d 处缺口，请选择部分行", maxBatchRows))
	}
	inv, err := r.inventory(ctx, a.DomainID)
	if err != nil {
		return nil, err
	}
	result := DraftResult{Devices: []DraftDevice{}, Issues: []DraftIssue{}, Verified: true}
	if len(inputs) > 0 {
		designer, err := operations.NewBatchDesigner(operations.BatchDesignerOptions{Store: inv})
		if err != nil {
			return nil, fmt.Errorf("firewall: designer: %w", err)
		}
		requests, err := designRequests(inputs)
		if err != nil {
			return nil, err
		}
		report, err := designer.Design(ctx, operations.BatchRequest{Requests: requests})
		if err != nil {
			return nil, fmt.Errorf("firewall: design: %w", err)
		}
		result = draftResult(inputs, report, inv)
	}
	return map[string]any{"basis": mustJSON(inv.basis), "result": mustJSON(result)}, nil
}

// designRequests asks for each gap in its policy view. The revision is
// left open so a redesign uses the current snapshot; flows it already
// permits come back covered.
func designRequests(inputs []designInput) ([]operations.AccessRequest, error) {
	limit := policy.Limits{}.WithDefaults().MaxRegions
	out := make([]operations.AccessRequest, 0, len(inputs))
	for _, in := range inputs {
		traffic, err := flow.NewTraffic(limit, in.Regions...)
		if err != nil {
			return nil, fmt.Errorf("firewall: design traffic: %w", err)
		}
		out = append(out, operations.AccessRequest{
			ID: in.RowKey, Traffic: traffic,
			Targets: []operations.AccessTarget{{Device: in.Device, Request: policy.Request{
				Scope: in.Scope, RuleSet: in.RuleSet, FromZone: fm.ID(in.FromZone), ToZone: fm.ID(in.ToZone),
			}}},
		})
	}
	return out, nil
}

func draftResult(inputs []designInput, report operations.BatchReport, inv *inventory) DraftResult {
	out := DraftResult{Devices: []DraftDevice{}, Issues: []DraftIssue{}, Verified: true}
	for _, dp := range report.Devices {
		id := instanceOf(dp.Device)
		dev := DraftDevice{InstanceID: id, InstanceName: inv.names[id], SnapshotID: inv.basis[id], Inputs: []DraftGap{}, Changes: []ChangeView{}}
		for _, src := range dp.Sources {
			in := inputs[src.Input]
			disposition := string(plan.BatchPending)
			if src.Index < len(dp.Batch.Inputs) {
				disposition = string(dp.Batch.Inputs[src.Index].Disposition)
			}
			if disposition != string(plan.BatchAccepted) && disposition != string(plan.BatchCovered) {
				out.Verified = false
			}
			dev.Inputs = append(dev.Inputs, DraftGap{
				RowKey: in.RowKey, FromZone: in.FromZone, ToZone: in.ToZone, Traffic: formatTraffic(in.Regions), Disposition: disposition,
			})
		}
		if p := dp.Batch.Plan; p != nil {
			proof := p.Proof()
			verified := proof.TargetSatisfied && proof.OutsidePreserved && proof.NATUnchanged
			out.Verified = out.Verified && verified
			dev.Plan = &DraftPlan{Verified: verified, Proof: proof, Cost: p.Cost(), Commands: p.Commands()}
			for _, c := range p.Changes() {
				dev.Changes = append(dev.Changes, changeView(c))
			}
		}
		out.Devices = append(out.Devices, dev)
	}
	for _, is := range report.Issues {
		out.Verified = false
		key := ""
		if is.Input >= 0 && is.Input < len(inputs) {
			key = inputs[is.Input].RowKey
		}
		issue := Issue{
			InstanceID: instanceOf(is.Device), Stage: is.Stage, Code: is.Code, Message: is.Message,
			Traffic: formatTraffic(is.Traffic.Regions()),
		}
		out.Issues = append(out.Issues, DraftIssue{Issue: issue, RowKey: key})
	}
	return out
}

func changeView(c plan.Change) ChangeView {
	v := ChangeView{Kind: changeKinds[c.Kind], Rule: string(c.Rule), Sources: []string{}, Destinations: []string{}, Services: []string{}}
	for _, r := range c.Sources {
		v.Sources = append(v.Sources, string(r.ID))
	}
	for _, r := range c.Destinations {
		v.Destinations = append(v.Destinations, string(r.ID))
	}
	for _, r := range c.Services {
		v.Services = append(v.Services, string(r.ID))
	}
	return v
}

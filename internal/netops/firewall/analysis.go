package firewall

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"

	"github.com/hibiken/asynq"

	"github.com/gatework/firemon/operations"

	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/page"
)

// AnalysisInput starts an analysis of a request at its version.
type AnalysisInput struct {
	RequestKey string `json:"requestKey" binding:"required,uuid"`
	Version    int64  `json:"version" binding:"required,gt=0"`
}

// AnalysisView is an analysis and whether its domain's snapshots have
// changed since it ran.
type AnalysisView struct {
	Analysis

	Stale bool `json:"stale"`
}

// CreateAnalysis queues an analysis of one of the actor's requests.
func (s *Service) CreateAnalysis(ctx context.Context, actor, requestID int64, in AnalysisInput) (Analysis, error) {
	req, err := s.request(ctx, s.db, actor, requestID)
	if err != nil {
		return Analysis{}, err
	}
	if req.Version != in.Version {
		return Analysis{}, ErrConflict
	}
	hash := hashOf(struct{ Request, Version int64 }{requestID, in.Version})
	if p, err := prior[Analysis](ctx, s.db, actor, in.RequestKey, hash); err != nil || p != nil {
		return deref(p), err
	}
	a := Analysis{
		RequestID: requestID, RequestVersion: req.Version, DomainID: req.DomainID, Status: JobQueued,
		RequestKey: in.RequestKey, PayloadHash: hash, Basis: json.RawMessage("{}"), Summary: json.RawMessage("{}"),
		CreatedBy: actor,
	}
	if err := s.db.WithContext(ctx).Create(&a).Error; err != nil {
		return Analysis{}, writeError(err, ErrKeyReused, ErrRequestNotFound, "create analysis")
	}
	if err := s.enqueue(ctx, analysisTask(a.ID)); err != nil {
		return Analysis{}, err
	}
	return a, nil
}

// Analyses returns one page of a request's analyses, newest first,
// without their results.
func (s *Service) Analyses(ctx context.Context, actor, requestID int64, q page.Query) (page.Result[Analysis], error) {
	if _, err := s.request(ctx, s.db, actor, requestID); err != nil {
		return page.Result[Analysis]{}, err
	}
	res, err := database.Paginate[Analysis](s.db.WithContext(ctx).Model(&Analysis{}).Omit("result", "design_inputs").
		Where("request_id = ?", requestID).Order("id DESC"), q)
	if err != nil {
		return page.Result[Analysis]{}, fmt.Errorf("firewall: list analyses: %w", err)
	}
	return res, nil
}

// Analysis returns one of the actor's analyses with its result.
func (s *Service) Analysis(ctx context.Context, actor, id int64) (AnalysisView, error) {
	a, err := s.analysis(ctx, actor, id)
	if err != nil {
		return AnalysisView{}, err
	}
	stale, err := s.stale(ctx, a.DomainID, a.Basis, a.Status)
	if err != nil {
		return AnalysisView{}, err
	}
	return AnalysisView{Analysis: a, Stale: stale}, nil
}

// CancelAnalysis cancels a queued analysis or interrupts a running one.
func (s *Service) CancelAnalysis(ctx context.Context, actor, id int64) error {
	if _, err := s.analysis(ctx, actor, id); err != nil {
		return err
	}
	return s.cancelJob(ctx, &Analysis{}, id, analysisTask(id).taskID)
}

func (s *Service) analysis(ctx context.Context, actor, id int64) (Analysis, error) {
	var a Analysis
	if err := s.db.WithContext(ctx).Omit("design_inputs").Take(&a, "id = ? AND created_by = ?", id, actor).Error; err != nil {
		return Analysis{}, notFound(err, ErrAnalysisNotFound, "load analysis")
	}
	return a, nil
}

// stale reports whether a finished job's snapshots are no longer current.
func (s *Service) stale(ctx context.Context, domainID int64, raw json.RawMessage, status JobStatus) (bool, error) {
	if status != JobSucceeded {
		return false, nil
	}
	var basis map[int64]int64
	if err := json.Unmarshal(raw, &basis); err != nil {
		return true, nil //nolint:nilerr // an unreadable basis cannot be trusted as current
	}
	now, err := s.currentBasis(ctx, domainID)
	if err != nil {
		return false, err
	}
	return !maps.Equal(basis, now), nil
}

func (r *Runner) analyzeTask(ctx context.Context, t *asynq.Task) error {
	id, err := decode(t)
	if err != nil {
		return err
	}
	ok, err := r.claimJob(ctx, &Analysis{}, id)
	if err != nil || !ok {
		return err
	}
	set, runErr := r.analyze(ctx, id)
	return r.finishJob(ctx, &Analysis{}, id, runErr, set)
}

// analyze evaluates the request's rows against the domain's current
// snapshots and returns the columns to record.
func (r *Runner) analyze(ctx context.Context, id int64) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(ctx, r.svc.cfg.AnalysisTimeout)
	defer cancel()
	var a Analysis
	if err := r.svc.db.WithContext(ctx).Take(&a, id).Error; err != nil {
		return nil, notFound(err, ErrAnalysisNotFound, "load analysis")
	}
	req, err := r.svc.request(ctx, r.svc.db, a.CreatedBy, a.RequestID)
	if err != nil {
		return nil, err
	}
	if req.Version != a.RequestVersion {
		return nil, ErrConflict.WithMessage("访问需求已修改，请重新分析")
	}
	rows, err := decodeRows(req.Rows)
	if err != nil {
		return nil, err
	}
	inv, err := r.inventory(ctx, a.DomainID)
	if err != nil {
		return nil, err
	}
	searcher, err := operations.NewSearcher(operations.SearcherOptions{Store: inv})
	if err != nil {
		return nil, fmt.Errorf("firewall: searcher: %w", err)
	}
	results := make([]RowResult, 0, len(rows))
	var design []designInput
	for start := 0; start < len(rows); start += maxBatchRows {
		chunk := rows[start:min(start+maxBatchRows, len(rows))]
		report, err := searcher.Query(ctx, operations.BatchRequest{Requests: accessRequests(chunk)})
		if err != nil {
			return nil, fmt.Errorf("firewall: query: %w", err)
		}
		res, gaps := condense(chunk, report, inv)
		results, design = append(results, res...), append(design, gaps...)
	}
	return map[string]any{
		"basis": mustJSON(inv.basis), "summary": mustJSON(summarize(results)),
		"result": mustJSON(AnalysisResult{Rows: results}), "design_inputs": mustJSON(nonNilSlice(design)),
	}, nil
}

package firemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"gorm.io/gorm"

	"github.com/gatework/firemon/traffic"

	"github.com/gatework/motor/internal/platform/database"
)

// RiskException records an operator's approval for an exact part of one snapshot finding.
type RiskException struct {
	ID             int64         `json:"id"`
	SnapshotID     int64         `json:"snapshotId"`
	ReviewID       int64         `json:"reviewId"`
	ControlID      string        `json:"controlId"`
	ControlVersion int64         `json:"controlVersion"`
	RuleID         string        `json:"ruleId"`
	Fingerprint    string        `json:"fingerprint"`
	Title          string        `json:"title"`
	Owner          string        `json:"owner"`
	Reason         string        `json:"reason"`
	Scope          traffic.Space `json:"scope" gorm:"serializer:json;type:jsonb"`
	StartsAt       time.Time     `json:"startsAt"`
	EndsAt         time.Time     `json:"endsAt"`
	RevokedAt      *time.Time    `json:"revokedAt"`
	RevokedBy      *int64        `json:"revokedBy"`
	CreatedAt      time.Time     `json:"createdAt"`
	CreatedBy      int64         `json:"createdBy"`
	RequestKey     string        `json:"-"`
	PayloadHash    string        `json:"-"`
	State          string        `json:"state" gorm:"-"`
}

// TableName returns the PostgreSQL table for frozen risk exceptions.
func (RiskException) TableName() string { return "firemon_risk_exceptions" }

// RiskExceptionInput restricts an approval to traffic proven by a persisted review.
type RiskExceptionInput struct {
	RequestKey  string        `json:"requestKey" binding:"required,uuid"`
	ReviewID    int64         `json:"reviewId" binding:"required,gt=0"`
	ControlID   string        `json:"controlId" binding:"required,max=80"`
	RuleID      string        `json:"ruleId" binding:"required,max=1024"`
	Fingerprint string        `json:"fingerprint" binding:"required,max=128"`
	Title       string        `json:"title" binding:"required,max=160"`
	Owner       string        `json:"owner" binding:"required,max=120"`
	Reason      string        `json:"reason" binding:"required,max=1200"`
	Scope       traffic.Space `json:"scope" binding:"required"`
	StartsAt    time.Time     `json:"startsAt" binding:"required"`
	EndsAt      time.Time     `json:"endsAt" binding:"required"`
}

// ApproveRiskException locks the instance revision and validates the full product of all dimensions.
func (s *Service) ApproveRiskException(ctx context.Context, actor, snapshotID int64, in RiskExceptionInput) (RiskException, error) {
	var record RiskException
	hash := hashOf(struct {
		SnapshotID int64
		Input      RiskExceptionInput
	}{snapshotID, in})
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		snap, err := writableRiskSnapshot(tx, snapshotID)
		if err != nil {
			return err
		}
		err = tx.Take(&record, "created_by = ? AND request_key = ?", actor, in.RequestKey).Error
		if err == nil {
			if record.PayloadHash != hash {
				return ErrKeyReused
			}
			return nil
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return fmt.Errorf("firemon: find risk exception: %w", err)
		}
		current, err := riskSettings(tx, snap.InstanceID)
		if err != nil {
			return err
		}
		var review LifecycleJob
		err = tx.Select("id", "result").Take(&review, "id = ? AND snapshot_id = ? AND kind = ? AND status = ?", in.ReviewID, snapshotID, lifecycleRisk, JobSucceeded).Error
		if err != nil {
			return notFound(err, errRiskBasis, "load risk evidence")
		}
		var report riskReport
		if err := json.Unmarshal(review.Result, &report); err != nil {
			return fmt.Errorf("firemon: decode risk review: %w", err)
		}
		if report.Version != current.Version || report.Baseline != snap.SemanticDigest {
			return errRiskBasis
		}
		f, ok := exceptionBasis(report.Findings, in)
		if !ok {
			return errRiskInput
		}
		if !in.EndsAt.After(in.StartsAt) || !in.EndsAt.After(s.now()) || strings.TrimSpace(in.Title) == "" || strings.TrimSpace(in.Reason) == "" || strings.TrimSpace(in.Owner) == "" {
			return errRiskInput
		}
		record = RiskException{SnapshotID: snapshotID, ReviewID: review.ID, ControlID: f.ControlID, ControlVersion: f.ControlVersion, RuleID: f.RuleID, Fingerprint: f.Fingerprint, Title: strings.TrimSpace(in.Title), Owner: strings.TrimSpace(in.Owner), Reason: strings.TrimSpace(in.Reason), Scope: in.Scope, StartsAt: in.StartsAt, EndsAt: in.EndsAt, CreatedAt: s.now(), CreatedBy: actor, RequestKey: in.RequestKey, PayloadHash: hash}
		if err := tx.Create(&record).Error; err != nil {
			return writeError(err, ErrKeyReused, errRiskBasis, "insert risk exception")
		}
		return nil
	})
	return record, err
}

func exceptionBasis(findings []RiskFinding, in RiskExceptionInput) (RiskFinding, bool) {
	if in.Scope.IsEmpty() {
		return RiskFinding{}, false
	}
	for _, finding := range findings {
		if finding.ControlID == in.ControlID && finding.RuleID == in.RuleID && finding.Fingerprint == in.Fingerprint && finding.Raw != nil && finding.Raw.ContainsSpace(in.Scope) {
			return finding, true
		}
	}
	return RiskFinding{}, false
}

// RevokeRiskException retains the approval and records the actor who withdrew it.
func (s *Service) RevokeRiskException(ctx context.Context, actor, id int64) error {
	res := s.db.WithContext(ctx).Model(&RiskException{}).Where("id = ? AND revoked_at IS NULL", id).Updates(map[string]any{"revoked_by": actor, "revoked_at": s.now()})
	return database.Affected(res, ErrConflict)
}

// GovernanceView is a risk review at one requested instant.
type GovernanceView struct {
	CanReview  bool            `json:"canReview"`
	Writable   bool            `json:"writable"`
	Zones      []string        `json:"zones"`
	SnapshotID int64           `json:"snapshotId"`
	At         time.Time       `json:"at"`
	Settings   RiskSettings    `json:"settings"`
	Review     *LifecycleJob   `json:"review,omitempty"`
	Findings   []RiskFinding   `json:"findings"`
	Exceptions []RiskException `json:"exceptions"`
	Truncated  bool            `json:"truncated"`
}

// Governance reads the latest risk review for the current policy revision and applies active exceptions.
func (s *Service) Governance(ctx context.Context, snapshotID int64, at time.Time) (GovernanceView, error) {
	snap, err := s.Snapshot(ctx, snapshotID)
	if err != nil {
		return GovernanceView{}, err
	}
	db := s.db.WithContext(ctx)
	config, err := riskSettings(db, snap.InstanceID)
	if err != nil {
		return GovernanceView{}, err
	}
	if at.IsZero() {
		at = s.now()
	}
	view := GovernanceView{SnapshotID: snapshotID, At: at, Settings: config, Findings: []RiskFinding{}}
	inst, err := s.instance(ctx, db, snap.InstanceID)
	if err != nil {
		return view, err
	}
	view.CanReview = snap.Complete && inst.ArchivedAt == nil && snap.usesCurrentParser()
	view.Writable = view.CanReview && inst.CurrentSnapshotID != nil && *inst.CurrentSnapshotID == snapshotID
	if err := db.Model(&Object{}).Where("snapshot_id = ? AND kind = ?", snapshotID, KindZone).Order("position").Pluck("native_id", &view.Zones).Error; err != nil {
		return view, fmt.Errorf("firemon: read risk zones: %w", err)
	}
	if err := db.Where("snapshot_id = ?", snapshotID).Order("id DESC").Find(&view.Exceptions).Error; err != nil {
		return view, fmt.Errorf("firemon: list risk exceptions: %w", err)
	}
	var job LifecycleJob
	err = db.Omit("input").Where("snapshot_id = ? AND kind = ? AND input->'riskSettings'->>'version' = ?", snapshotID, lifecycleRisk, fmt.Sprint(config.Version)).Order("id DESC").Take(&job).Error
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return view, fmt.Errorf("firemon: load risk review: %w", err)
	}
	if err == nil {
		if job.Status == JobSucceeded {
			var report riskReport
			if err := json.Unmarshal(job.Result, &report); err != nil {
				return view, fmt.Errorf("firemon: decode risk findings: %w", err)
			}
			if report.Version != config.Version || report.Baseline != snap.SemanticDigest {
				return view, errRiskBasis
			}
			view.Findings, view.Truncated = report.Findings, report.Truncated
		}
		job.Result = nil
		view.Review = &job
	}
	view.applyExceptions()
	return view, nil
}

type riskIdentity struct {
	control, rule, fingerprint string
	version                    int64
}

func (v *GovernanceView) applyExceptions() {
	groups := map[riskIdentity][]RiskException{}
	versions := map[string]int64{}
	for _, c := range v.Settings.Controls {
		versions[c.ID] = c.Version
	}
	for i := range v.Exceptions {
		e := &v.Exceptions[i]
		switch {
		case e.RevokedAt != nil && !v.At.Before(*e.RevokedAt):
			e.State = "revoked"
		case v.At.Before(e.StartsAt) || v.At.Before(e.CreatedAt):
			e.State = "scheduled"
		case !v.At.Before(e.EndsAt):
			e.State = "expired"
		case versions[e.ControlID] != e.ControlVersion:
			e.State = "review"
		default:
			e.State = "active"
		}
		if e.State == "active" {
			k := riskIdentity{e.ControlID, e.RuleID, e.Fingerprint, e.ControlVersion}
			groups[k] = append(groups[k], *e)
		}
	}
	for i := range v.Findings {
		f := &v.Findings[i]
		f.apply(groups[riskIdentity{f.ControlID, f.RuleID, f.Fingerprint, f.ControlVersion}])
	}
}

func (f *RiskFinding) apply(exceptions []RiskException) {
	f.Status = "unknown"
	if f.Raw == nil {
		return
	}
	region := traffic.NewRegion(*f.Raw)
	for _, e := range exceptions {
		if !region.Overlaps(e.Scope) {
			continue
		}
		region = region.Subtract(e.Scope)
		f.ExceptionIDs = append(f.ExceptionIDs, e.ID)
		if region.Len() > 2048 {
			f.Reasons = append(f.Reasons, "例外叠加超出可验证范围，请缩小范围再核对")
			return
		}
	}
	f.Remaining = region.Spaces()
	switch {
	case !region.IsEmpty() && len(f.ExceptionIDs) > 0:
		f.Status = "partial"
	case !region.IsEmpty():
		f.Status = "open"
	case len(f.Reasons) == 0:
		f.Status = "excepted"
	}
}

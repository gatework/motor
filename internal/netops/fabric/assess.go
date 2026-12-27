package fabric

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"

	"gorm.io/gorm"

	fabricdevice "github.com/gatework/fabric/device"
	"github.com/gatework/fabric/observation"
	"github.com/gatework/netops/v2/assess"

	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/page"
)

// severityOrder sorts findings most severe first.
const assessmentFormat = "fabric-scoped:"

const severityOrder = "array_position(ARRAY['critical','high','medium','low','info'], severity)"

// FindingFilter selects findings of one assessment, the latest by default.
type FindingFilter struct {
	page.Query

	AssessmentID int64  `form:"assessmentId"`
	FindingID    int64  `form:"findingId" binding:"min=0"`
	Severity     string `form:"severity"`
	Scope        string `form:"scope"`
	DeviceID     int64  `form:"deviceId"`
	Rule         string `form:"rule"`
	Category     string `form:"category"`
	Keyword      string `form:"keyword"`
}

// skippedRule is a rule that could not conclude, which is why an
// assessment is incomplete.
type skippedRule struct {
	Scope    string   `json:"scope"`
	DeviceID int64    `json:"deviceId,omitempty"`
	Host     string   `json:"host,omitempty"`
	Rule     string   `json:"rule"`
	State    string   `json:"state"`
	Reason   string   `json:"reason,omitempty"`
	Missing  []string `json:"missing,omitempty"`
}

// Assessments returns one page of a fabric's assessment history.
func (s *Service) Assessments(ctx context.Context, fabricID int64, q page.Query) (page.Result[Assessment], error) {
	return listHistory[Assessment](ctx, s, fabricID, q)
}

// Findings returns one page of findings, most severe first.
func (s *Service) Findings(ctx context.Context, fabricID int64, f FindingFilter) (page.Result[Finding], error) {
	assessmentID := f.AssessmentID
	if assessmentID == 0 && f.FindingID == 0 {
		a, err := s.latestAssessment(ctx, fabricID)
		if err != nil {
			return page.Result[Finding]{}, err
		}
		if a == nil {
			if _, err := s.load(ctx, fabricID); err != nil {
				return page.Result[Finding]{}, err
			}
			return page.New([]Finding{}, 0, f.Normalize()), nil
		}
		assessmentID = a.ID
	}
	q := s.db.WithContext(ctx).Model(&Finding{}).
		Where("assessment_id IN (SELECT id FROM fabric_assessments WHERE fabric_id = ?)", fabricID)
	if assessmentID > 0 {
		q = q.Where("assessment_id = ?", assessmentID)
	}
	if f.FindingID > 0 {
		q = q.Where("id = ?", f.FindingID)
	}
	for _, c := range []struct{ col, v string }{
		{"severity", f.Severity}, {"scope", f.Scope}, {"rule", f.Rule}, {"category", f.Category},
	} {
		if c.v != "" {
			q = q.Where(c.col+" = ?", c.v)
		}
	}
	if f.DeviceID > 0 {
		q = q.Where("device_id = ?", f.DeviceID)
	}
	if f.Keyword != "" {
		like := database.Like(f.Keyword)
		q = q.Where("title ILIKE ? OR subject ILIKE ? OR rule ILIKE ?", like, like, like)
	}
	q = q.Order(severityOrder).Order("id")
	res, err := database.Paginate[Finding](q, f.Query)
	if err != nil {
		return page.Result[Finding]{}, fmt.Errorf("fabric: findings: %w", err)
	}
	return res, nil
}

// assessFabric assesses a fabric's current evidence. A result identical to
// the latest assessment only refreshes its checked_at.
func (s *Service) assessFabric(ctx context.Context, fabricID int64, collectionID *int64) error {
	m, err := s.loadModel(ctx, fabricID)
	if err != nil {
		return err
	}
	devices, byHost := m.typed(s)
	expected := make([]fabricdevice.Identity, 0, len(m.devices))
	for _, d := range m.devices {
		expected = append(expected, switchIdentity(d, m.fabric.Code))
	}
	report, err := observation.AssessMembers(ctx, m.fabric.Code, expected, devices)
	if err != nil {
		return fmt.Errorf("fabric: assess %d: %w", fabricID, err)
	}
	a, findings, err := summarizeReport(report, byHost)
	if err != nil {
		return err
	}
	a.FabricID, a.CollectionID = fabricID, collectionID
	a.Complete = a.Complete && len(devices) == len(m.devices)
	a.MemberCount, a.ObservedCount = len(m.devices), len(devices)
	return s.recordAssessment(ctx, a, findings, m.assessmentScope())
}

// assessmentScope prevents an old finding from following a replacement device
// or returning after a round trip between fabrics. The roster is name/ID sorted.
func (m model) assessmentScope() string {
	sum := sha256.New()
	for _, d := range m.devices {
		fmt.Fprintf(sum, "%d:%d:%d:%t:%q:%q:%q\n", d.ID, m.generations[d.ID], d.IdentityGeneration, d.IdentityConflict, d.Name, hostOf(d), d.Role)
	}
	return assessmentFormat + hex.EncodeToString(sum.Sum(nil)) + ":"
}

func (s *Service) recordAssessment(ctx context.Context, a Assessment, findings []Finding, scope string) error {
	sum := sha256.New()
	head, err := json.Marshal([]any{a.Complete, a.MemberCount, a.ObservedCount, a.Skipped})
	if err != nil {
		return fmt.Errorf("fabric: hash assessment: %w", err)
	}
	sum.Write(head)
	for _, f := range findings {
		sum.Write([]byte{0})
		sum.Write(f.Data)
	}
	a.ResultHash = scope + hex.EncodeToString(sum.Sum(nil))
	now := s.now()
	latest, err := s.latestAssessment(ctx, a.FabricID)
	if err != nil {
		return err
	}
	if latest != nil && latest.ResultHash == a.ResultHash {
		if err := s.db.WithContext(ctx).Model(&Assessment{}).Where("id = ?", latest.ID).
			Update("checked_at", now).Error; err != nil {
			return fmt.Errorf("fabric: touch assessment %d: %w", latest.ID, err)
		}
		return nil
	}
	a.CreatedAt, a.CheckedAt = now, now
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&a).Error; err != nil {
			return fmt.Errorf("fabric: insert assessment: %w", err)
		}
		for i := range findings {
			findings[i].AssessmentID = a.ID
		}
		if len(findings) > 0 {
			if err := tx.CreateInBatches(&findings, 500).Error; err != nil {
				return fmt.Errorf("fabric: insert findings: %w", err)
			}
		}
		return nil
	})
}

func (s *Service) latestAssessment(ctx context.Context, fabricID int64) (*Assessment, error) {
	devices, gens, err := s.membersWithGenerations(ctx, fabricID)
	if err != nil {
		return nil, err
	}
	scope := model{devices: devices, generations: gens}.assessmentScope()
	var a Assessment
	// An assessment summarizes the whole fabric. A subsequent write to
	// any member retires that summary from current views and counts.
	err = s.db.WithContext(ctx).Where("fabric_id = ? AND result_hash LIKE ?", fabricID, scope+"%").
		Where(`NOT EXISTS (SELECT 1 FROM fabric_refreshes r
			WHERE r.fabric_id = fabric_assessments.fabric_id AND r.invalidated_at >= fabric_assessments.checked_at)`).
		Order("id DESC").Take(&a).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil //nolint:nilnil // a fabric that was never assessed has no assessment
	}
	if err != nil {
		return nil, fmt.Errorf("fabric: latest assessment %d: %w", fabricID, err)
	}
	return &a, nil
}

// summarizeReport flattens a Fabric SDK report into an assessment and its
// findings. Fabric-scoped findings are attributed to a device when their
// subject names a member host.
func summarizeReport(r observation.Report, byHost map[string]int64) (Assessment, []Finding, error) {
	a := Assessment{Complete: !r.Incomplete(), Counts: map[string]int{}}
	var findings []Finding
	skipped := []skippedRule{}
	add := func(scope string, host string, as assess.Assessment) error {
		for _, o := range as.Rules {
			if o.State == assess.RuleSkipped || o.State == assess.RuleFailed {
				sr := skippedRule{Scope: scope, DeviceID: byHost[host], Host: host, Rule: string(o.Rule), State: string(o.State), Reason: string(o.Reason)}
				for _, d := range o.Missing {
					sr.Missing = append(sr.Missing, dimensionName(d))
				}
				skipped = append(skipped, sr)
			}
		}
		for _, f := range as.Findings {
			row, err := findingRow(scope, host, f, byHost)
			if err != nil {
				return err
			}
			a.Counts[row.Severity]++
			findings = append(findings, row)
		}
		return nil
	}
	for _, id := range slices.Sorted(maps.Keys(r.Switches)) {
		if err := add("device", id, r.Switches[id]); err != nil {
			return Assessment{}, nil, err
		}
	}
	for _, id := range slices.Sorted(maps.Keys(r.Fabrics)) {
		if err := add("fabric", "", r.Fabrics[id]); err != nil {
			return Assessment{}, nil, err
		}
	}
	a.FindingCount = len(findings)
	highest := assess.SeverityUnset
	for _, f := range r.Findings() {
		highest = max(highest, f.Severity)
	}
	if highest.Valid() {
		a.Highest = highest.String()
	}
	body, err := json.Marshal(skipped)
	if err != nil {
		return Assessment{}, nil, fmt.Errorf("fabric: encode skipped rules: %w", err)
	}
	a.Skipped = body
	return a, findings, nil
}

func findingRow(scope, host string, f assess.Finding, byHost map[string]int64) (Finding, error) {
	body, err := json.Marshal(f)
	if err != nil {
		return Finding{}, fmt.Errorf("fabric: encode finding %s: %w", f.Rule, err)
	}
	row := Finding{
		Scope: scope, Rule: string(f.Rule), Severity: f.Severity.String(), Category: string(f.Category),
		Subject: f.Subject.String(), Title: f.Title, Data: body,
	}
	if host == "" {
		for _, sub := range slices.Backward(f.Subject.Parts()) {
			if _, ok := byHost[sub.Key]; ok {
				host = sub.Key
				break
			}
		}
	}
	if id, ok := byHost[host]; ok {
		row.DeviceID = &id
	}
	return row, nil
}

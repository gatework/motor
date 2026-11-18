package firewall

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"gorm.io/gorm"

	fm "github.com/gatework/firemon"
	"github.com/gatework/firemon/operations"
	"github.com/gatework/firemon/snapshot"

	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/page"
)

// maxBatchRows is how many rows firemon evaluates in one batch.
const maxBatchRows = 100

const maxCell = 4096

// Row is one line of an access request: source and destination addresses
// (IPs, prefixes, ranges or native object names) and services such as 443,
// udp/53 or tcp/1024-65535/443. An empty service means any.
type Row struct {
	Key         string `json:"key"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Service     string `json:"service"`
	Notes       string `json:"notes"`
}

// RowError locates an invalid field of a row.
type RowError struct {
	Field  string `json:"field"`
	Reason string `json:"reason"`
}

// NormalizedRow is a row with its parsed sets or the reason it is invalid.
type NormalizedRow struct {
	Row

	Status       string    `json:"status"` // ok or invalid
	Sources      []string  `json:"sources"`
	Destinations []string  `json:"destinations"`
	Services     []string  `json:"services"`
	Error        *RowError `json:"error,omitempty"`
}

// NormalizeInput is pasted text (tab- or comma-separated columns: source,
// destination, service, notes) or rows.
type NormalizeInput struct {
	Text string `json:"text"`
	Rows []Row  `json:"rows"`
}

// RequestInput creates or edits a saved access request. A zero domain is
// the default domain.
type RequestInput struct {
	Title    string `json:"title" binding:"required,max=200"`
	DomainID int64  `json:"domainId" binding:"min=0"`
	Rows     []Row  `json:"rows" binding:"required,min=1"`
	Version  int64  `json:"version"`
}

// Normalize parses rows as a query would and reports each row's sets or
// problem, without saving anything.
func (s *Service) Normalize(ctx context.Context, in NormalizeInput) ([]NormalizedRow, error) {
	rows := in.Rows
	if strings.TrimSpace(in.Text) != "" {
		var err error
		if rows, err = splitRows(in.Text); err != nil {
			return nil, err
		}
	}
	rows, err := s.checkRows(rows)
	if err != nil {
		return nil, err
	}
	return normalizeRows(ctx, rows)
}

// Requests returns one page of the actor's saved requests, newest first.
func (s *Service) Requests(ctx context.Context, actor int64, q page.Query) (page.Result[Request], error) {
	res, err := database.Paginate[Request](s.db.WithContext(ctx).Model(&Request{}).Omit("rows").
		Where("created_by = ?", actor).Order("id DESC"), q)
	if err != nil {
		return page.Result[Request]{}, fmt.Errorf("firewall: list requests: %w", err)
	}
	return res, nil
}

// Request returns one of the actor's saved requests with its rows.
func (s *Service) Request(ctx context.Context, actor, id int64) (Request, error) {
	return s.request(ctx, s.db, actor, id)
}

// CreateRequest saves an access request.
func (s *Service) CreateRequest(ctx context.Context, actor int64, in RequestInput) (Request, error) {
	rows, err := s.checkRows(in.Rows)
	if err != nil {
		return Request{}, err
	}
	domainID, err := s.domainOrDefault(ctx, in.DomainID)
	if err != nil {
		return Request{}, err
	}
	r := Request{
		Title: strings.TrimSpace(in.Title), DomainID: domainID, Rows: mustJSON(rows), RowCount: len(rows),
		Version: 1, CreatedBy: actor,
	}
	if err := s.db.WithContext(ctx).Create(&r).Error; err != nil {
		return Request{}, writeError(err, nil, ErrDomainNotFound, "create request")
	}
	return r, nil
}

// UpdateRequest replaces a request's title, domain and rows at its
// version. Earlier analyses keep the version they evaluated.
func (s *Service) UpdateRequest(ctx context.Context, actor, id int64, in RequestInput) (Request, error) {
	rows, err := s.checkRows(in.Rows)
	if err != nil {
		return Request{}, err
	}
	domainID, err := s.domainOrDefault(ctx, in.DomainID)
	if err != nil {
		return Request{}, err
	}
	if _, err := s.request(ctx, s.db, actor, id); err != nil {
		return Request{}, err
	}
	res := s.db.WithContext(ctx).Model(&Request{}).Where("id = ? AND created_by = ? AND version = ?", id, actor, in.Version).
		Updates(map[string]any{
			"title": strings.TrimSpace(in.Title), "domain_id": domainID, "rows": mustJSON(rows), "row_count": len(rows),
			"version": gorm.Expr("version + 1"), "updated_at": s.now(),
		})
	if err := database.Affected(res, ErrConflict); err != nil {
		return Request{}, err
	}
	return s.request(ctx, s.db, actor, id)
}

// DeleteRequest removes one of the actor's requests with its analyses and
// drafts.
func (s *Service) DeleteRequest(ctx context.Context, actor, id, version int64) error {
	if _, err := s.request(ctx, s.db, actor, id); err != nil {
		return err
	}
	res := s.db.WithContext(ctx).Where("id = ? AND created_by = ? AND version = ?", id, actor, version).Delete(&Request{})
	return database.Affected(res, ErrConflict)
}

// request loads a request only for its creator; others see not found.
func (s *Service) request(ctx context.Context, db *gorm.DB, actor, id int64) (Request, error) {
	var r Request
	if err := db.WithContext(ctx).Take(&r, "id = ? AND created_by = ?", id, actor).Error; err != nil {
		return Request{}, notFound(err, ErrRequestNotFound, "load request")
	}
	return r, nil
}

// checkRows bounds rows and gives every row a unique key.
func (s *Service) checkRows(rows []Row) ([]Row, error) {
	if len(rows) == 0 {
		return nil, ErrRows.WithMessage("至少需要一行")
	}
	if len(rows) > s.cfg.MaxRequestRows {
		return nil, ErrRows.WithMessage(fmt.Sprintf("最多 %d 行", s.cfg.MaxRequestRows))
	}
	out := make([]Row, len(rows))
	seen := map[string]bool{}
	for i, r := range rows {
		r.Key, r.Source, r.Destination = strings.TrimSpace(r.Key), strings.TrimSpace(r.Source), strings.TrimSpace(r.Destination)
		r.Service, r.Notes = strings.TrimSpace(r.Service), strings.TrimSpace(r.Notes)
		for _, v := range []string{r.Key, r.Source, r.Destination, r.Service, r.Notes} {
			if len(v) > maxCell {
				return nil, ErrRows.WithMessage(fmt.Sprintf("第 %d 行内容过长", i+1))
			}
		}
		if r.Key == "" {
			r.Key = "r" + strconv.Itoa(i+1)
		}
		if seen[r.Key] {
			return nil, ErrRows.WithMessage("行标识重复: " + r.Key)
		}
		seen[r.Key] = true
		out[i] = r
	}
	return out, nil
}

// splitRows reads pasted text. Tab-separated text (from a spreadsheet) is
// split on tabs; other text is read as CSV, so a cell holding several
// addresses separated by commas must be quoted. A header row is skipped.
func splitRows(text string) ([]Row, error) {
	var records [][]string
	if strings.Contains(text, "\t") {
		for line := range strings.SplitSeq(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
			if strings.TrimSpace(line) != "" {
				records = append(records, strings.Split(line, "\t"))
			}
		}
	} else {
		cr := csv.NewReader(strings.NewReader(text))
		cr.FieldsPerRecord, cr.TrimLeadingSpace = -1, true
		var err error
		if records, err = cr.ReadAll(); err != nil {
			return nil, ErrRows.WithMessage("无法解析粘贴的内容，含逗号的单元格请加引号")
		}
	}
	rows := make([]Row, 0, len(records))
	for i, rec := range records {
		cell := func(n int) string {
			if n < len(rec) {
				return strings.TrimSpace(rec[n])
			}
			return ""
		}
		if i == 0 && isHeader(cell(0)) {
			continue
		}
		rows = append(rows, Row{Source: cell(0), Destination: cell(1), Service: cell(2), Notes: cell(3)})
	}
	return rows, nil
}

func isHeader(s string) bool {
	switch strings.ToLower(s) {
	case "source", "src", "源", "源地址", "源ip":
		return true
	}
	return false
}

// normalizeRows runs firemon's input grammar over rows by querying an
// empty inventory, which parses every row without locating it anywhere.
func normalizeRows(ctx context.Context, rows []Row) ([]NormalizedRow, error) {
	searcher, err := operations.NewSearcher(operations.SearcherOptions{Store: emptyInventory{}})
	if err != nil {
		return nil, fmt.Errorf("firewall: searcher: %w", err)
	}
	out := make([]NormalizedRow, 0, len(rows))
	for start := 0; start < len(rows); start += maxBatchRows {
		chunk := rows[start:min(start+maxBatchRows, len(rows))]
		report, err := searcher.Query(ctx, operations.BatchRequest{Requests: accessRequests(chunk)})
		if err != nil {
			return nil, fmt.Errorf("firewall: normalize: %w", err)
		}
		for i, in := range report.Inputs {
			out = append(out, normalizedRow(chunk[i], in))
		}
	}
	return out, nil
}

func accessRequests(rows []Row) []operations.AccessRequest {
	out := make([]operations.AccessRequest, len(rows))
	for i, r := range rows {
		out[i] = operations.AccessRequest{ID: r.Key, Src: r.Source, Dst: r.Destination, Service: r.Service}
	}
	return out
}

func normalizedRow(r Row, in operations.RequestOutcome) NormalizedRow {
	out := NormalizedRow{Row: r, Status: "ok", Sources: []string{}, Destinations: []string{}, Services: []string{}}
	switch {
	case in.Error != nil:
		out.Status, out.Error = "invalid", &RowError{Field: in.Error.Field, Reason: in.Error.Reason}
	case in.Normalized != nil:
		n := in.Normalized
		out.Sources, out.Destinations = formatRanges(n.Sources), formatRanges(n.Destinations)
		for _, t := range n.Services {
			out.Services = append(out.Services, formatTerm(t))
		}
		if len(out.Services) == 0 {
			out.Services = []string{"any"}
		}
	default:
		out.Status, out.Error = "invalid", &RowError{Field: "input", Reason: "empty request"}
	}
	return out
}

// emptyInventory is a firemon inventory with no firewalls.
type emptyInventory struct{}

func (emptyInventory) Manifest(context.Context) (snapshot.Manifest, error) {
	return snapshot.Manifest{
		Version: 1, Devices: map[string]snapshot.Head{}, Reservations: map[string]snapshot.Reservation{},
		Publications: map[string]snapshot.Publication{}, Acknowledged: map[string]uint64{},
	}, nil
}

func (emptyInventory) Load(context.Context, string) (*fm.Firewall, error) {
	return nil, snapshot.ErrNotFound
}

func decodeRows(raw json.RawMessage) ([]Row, error) {
	var rows []Row
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, fmt.Errorf("firewall: decode rows: %w", err)
	}
	return rows, nil
}

package firemon

import (
	"context"
	"fmt"
	"slices"

	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/page"
)

// ObjectFilter selects objects of one kind in a snapshot.
type ObjectFilter struct {
	page.Query

	WithDetails  bool `form:"withDetails"`
	WithEvidence bool `form:"withEvidence"`

	Keyword string `form:"keyword"`
	Scope   string `form:"scope"`
}

// Reference is one edge between two objects, seen from either end.
type Reference struct {
	Role   string `json:"role"`
	Object Object `json:"object"`
}

// References lists what an object refers to and what refers to it.
type References struct {
	Uses   []Reference `json:"uses"`
	UsedBy []Reference `json:"usedBy"`
}

// listColumns are the snapshot columns a list shows.
var listColumns = []string{
	"id", "instance_id", "revision", "origin", "vendor", "context", "software", "parser_version",
	"semantic_digest", "source_digest", "source_bytes", "complete", "diagnostic_count", "object_counts",
	"captured_at", "created_at",
}

// Snapshots returns one page of an instance's snapshots, newest first.
func (s *Service) Snapshots(ctx context.Context, instanceID int64, q page.Query) (page.Result[Snapshot], error) {
	inst, err := s.instance(ctx, s.db, instanceID)
	if err != nil {
		return page.Result[Snapshot]{}, err
	}
	db := s.db.WithContext(ctx).Model(&Snapshot{}).Select(listColumns).Where("instance_id = ?", instanceID).Order("id DESC")
	res, err := database.Paginate[Snapshot](db, q)
	if err != nil {
		return page.Result[Snapshot]{}, fmt.Errorf("firemon: list snapshots: %w", err)
	}
	for i := range res.List {
		res.List[i].Current = inst.CurrentSnapshotID != nil && *inst.CurrentSnapshotID == res.List[i].ID
	}
	return res, nil
}

// Snapshot returns one snapshot with its diagnostics.
func (s *Service) Snapshot(ctx context.Context, id int64) (Snapshot, error) {
	var snap Snapshot
	if err := s.db.WithContext(ctx).Omit("networks", "zone_networks").Take(&snap, id).Error; err != nil {
		return Snapshot{}, notFound(err, ErrSnapshotNotFound, "load snapshot")
	}
	return snap, nil
}

// Objects returns one page of a snapshot's objects of kind in native order.
func (s *Service) Objects(ctx context.Context, snapshotID int64, kind Kind, f ObjectFilter) (page.Result[Object], error) {
	if !slices.Contains(Kinds, kind) {
		return page.Result[Object]{}, ErrKind
	}
	snap, err := s.Snapshot(ctx, snapshotID)
	if err != nil {
		return page.Result[Object]{}, err
	}
	q := s.db.WithContext(ctx).Model(&Object{}).Where("snapshot_id = ? AND kind = ?", snapshotID, kind)
	if !f.WithEvidence {
		if f.WithDetails {
			q = q.Omit("evidence")
		} else {
			q = q.Omit("detail", "evidence")
		}
	}
	if f.Keyword != "" {
		like := database.Like(f.Keyword)
		q = q.Where("name ILIKE ? OR native_id ILIKE ? OR summary ILIKE ?", like, like, like)
	}
	if f.Scope != "" {
		q = q.Where("scope = ?", f.Scope)
	}
	res, err := database.Paginate[Object](q.Order("position"), f.Query)
	if err != nil {
		return page.Result[Object]{}, fmt.Errorf("firemon: list objects: %w", err)
	}
	if f.WithEvidence {
		if err := s.historicalEvidence(ctx, snap, res.List); err != nil {
			return page.Result[Object]{}, err
		}
	}
	return res, nil
}

// Object returns one object with its native detail.
func (s *Service) Object(ctx context.Context, id int64) (Object, error) {
	var o Object
	if err := s.db.WithContext(ctx).Take(&o, id).Error; err != nil {
		return Object{}, notFound(err, ErrObjectNotFound, "load object")
	}
	if len(o.Evidence) == 0 {
		snap, err := s.Snapshot(ctx, o.SnapshotID)
		if err != nil {
			return Object{}, err
		}
		objects := []Object{o}
		if err := s.historicalEvidence(ctx, snap, objects); err != nil {
			return Object{}, err
		}
		o = objects[0]
	}
	return o, nil
}

// References returns an object's references in both directions.
func (s *Service) References(ctx context.Context, id int64) (References, error) {
	if _, err := s.Object(ctx, id); err != nil {
		return References{}, err
	}
	uses, err := s.refs(ctx, "from_id", "to_id", id)
	if err != nil {
		return References{}, err
	}
	usedBy, err := s.refs(ctx, "to_id", "from_id", id)
	if err != nil {
		return References{}, err
	}
	return References{Uses: uses, UsedBy: usedBy}, nil
}

// refs loads the objects at the other end of id's edges.
func (s *Service) refs(ctx context.Context, self, other string, id int64) ([]Reference, error) {
	var edges []ObjectRef
	if err := s.db.WithContext(ctx).Where(self+" = ?", id).Find(&edges).Error; err != nil {
		return nil, fmt.Errorf("firemon: references %d: %w", id, err)
	}
	out := make([]Reference, 0, len(edges))
	if len(edges) == 0 {
		return out, nil
	}
	ids := make([]int64, 0, len(edges))
	for _, e := range edges {
		ids = append(ids, pick(e, other))
	}
	var objs []Object
	if err := s.db.WithContext(ctx).Omit("detail", "evidence").Where("id IN ?", ids).Find(&objs).Error; err != nil {
		return nil, fmt.Errorf("firemon: referenced objects %d: %w", id, err)
	}
	byID := make(map[int64]Object, len(objs))
	for _, o := range objs {
		byID[o.ID] = o
	}
	for _, e := range edges {
		out = append(out, Reference{Role: e.Role, Object: byID[pick(e, other)]})
	}
	slices.SortFunc(out, func(a, b Reference) int {
		if a.Object.Kind != b.Object.Kind {
			return slices.Index(Kinds, a.Object.Kind) - slices.Index(Kinds, b.Object.Kind)
		}
		return a.Object.Position - b.Object.Position
	})
	return out, nil
}

func pick(e ObjectRef, column string) int64 {
	if column == "to_id" {
		return e.ToID
	}
	return e.FromID
}

// snapshotRelations returns the immutable graph in deterministic pages.
func (s *Service) snapshotRelations(ctx context.Context, snapshotID int64, q page.Query) (page.Result[ObjectRef], error) {
	if _, err := s.Snapshot(ctx, snapshotID); err != nil {
		return page.Result[ObjectRef]{}, err
	}
	res, err := database.Paginate[ObjectRef](s.db.WithContext(ctx).Model(&ObjectRef{}).Where("snapshot_id = ?", snapshotID).Order("from_id, to_id, role"), q)
	if err != nil {
		return page.Result[ObjectRef]{}, fmt.Errorf("firemon: list snapshot relations: %w", err)
	}
	return res, nil
}

package firemon

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"github.com/gatework/motor/internal/platform/auth"
	"github.com/gatework/motor/internal/platform/authz"
	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/httpx"
	"github.com/gatework/motor/internal/platform/page"
)

type configOverview struct {
	InstanceID    int64           `json:"instanceId"`
	RevisionCount int             `json:"revisionCount"`
	Snapshot      json.RawMessage `json:"snapshot" gorm:"type:jsonb"`
}

type collectionRecordFilter struct {
	page.Query
	InstanceID int64 `form:"instanceId" binding:"omitempty,gt=0"`
}

func (h *Handler) registerConfigurationRecords(r gin.IRoutes, z *authz.Guard) {
	list := z.Require(PermList)
	r.GET("/firemon/configuration-overview", list, func(c *gin.Context) {
		var rows []configOverview
		err := h.svc.db.WithContext(c.Request.Context()).Raw(`SELECT i.id AS instance_id, (SELECT count(*) FROM firemon_snapshots hist WHERE hist.instance_id=i.id) AS revision_count,
			CASE WHEN s.id IS NOT NULL THEN jsonb_build_object('id',s.id,'instanceId',s.instance_id,'origin',s.origin,'complete',s.complete,
			'parserVersion',s.parser_version,'createdAt',s.created_at,'capturedAt',s.captured_at,'objectCounts',s.object_counts,'sourceDigest',s.source_digest) END AS snapshot
			FROM firemon_instances i LEFT JOIN firemon_snapshots s ON s.id=coalesce(i.current_snapshot_id,i.latest_snapshot_id)
			WHERE i.archived_at IS NULL ORDER BY i.id`).Scan(&rows).Error
		httpx.Respond(c, rows, err)
	})
	r.GET("/firemon/collection-records", list, z.Require(PermQuery), func(c *gin.Context) { listBy(c, h.svc.collectionRecords) })
	r.POST("/firemon/collections/:id/retry", z.Require(PermCollect), func(c *gin.Context) {
		withBody(c, func(ctx context.Context, id int64, in struct {
			RequestKey string `json:"requestKey" binding:"required,uuid"`
			InstanceID int64  `json:"instanceId" binding:"required,gt=0"`
		}) (Collection, error) {
			return h.svc.RetryCollection(ctx, auth.Actor(c), id, in.InstanceID, in.RequestKey)
		})
	})
}
func (s *Service) collectionRecords(ctx context.Context, f collectionRecordFilter) (page.Result[CollectionDetail], error) {
	query := s.db.WithContext(ctx).Model(&Collection{}).Where("kind=?", CollectCapture)
	if f.InstanceID > 0 {
		inst, err := s.instance(ctx, s.db, f.InstanceID)
		if err != nil {
			return page.Result[CollectionDetail]{}, err
		}
		members, err := collectionMembers(s.db.WithContext(ctx), inst)
		if err != nil {
			return page.Result[CollectionDetail]{}, err
		}
		query = query.Where("EXISTS (SELECT 1 FROM firemon_collection_targets t WHERE t.collection_id=firemon_collections.id AND t.instance_id IN ?)", members)
	}
	rows, err := database.Paginate[Collection](query.Order("id DESC"), f.Query)
	if err != nil {
		return page.Result[CollectionDetail]{}, err
	}
	ids := make([]int64, 0, len(rows.List))
	for _, row := range rows.List {
		ids = append(ids, row.ID)
	}
	var targets []CollectionTarget
	if len(ids) > 0 {
		if err := s.db.WithContext(ctx).Where("collection_id IN ?", ids).Order("collection_id,id").Find(&targets).Error; err != nil {
			return page.Result[CollectionDetail]{}, err
		}
	}
	byCollection := make(map[int64][]CollectionTarget)
	for _, t := range targets {
		byCollection[t.CollectionID] = append(byCollection[t.CollectionID], t)
	}
	out := make([]CollectionDetail, 0, len(rows.List))
	for _, row := range rows.List {
		out = append(out, CollectionDetail{Collection: row, Targets: byCollection[row.ID]})
	}
	return page.New(out, rows.Count, page.Query{PageIndex: rows.PageIndex, PageSize: rows.PageSize}), nil
}

// RetryCollection repeats only the failed members of the selected logical firewall.
func (s *Service) RetryCollection(ctx context.Context, actor, id, instanceID int64, requestKey string) (Collection, error) {
	detail, err := s.Collection(ctx, id)
	if err != nil {
		return Collection{}, err
	}
	if detail.Kind != CollectCapture || (detail.Status != CollectionFailed && detail.Status != CollectionPartiallyFailed && detail.Status != CollectionCancelled) {
		return Collection{}, ErrConflict.WithMessage("只有失败或已取消的采集任务可以重试")
	}
	inst, err := s.instance(ctx, s.db, instanceID)
	if err != nil {
		return Collection{}, err
	}
	candidates, err := collectionMembers(s.db.WithContext(ctx), inst)
	if err != nil {
		return Collection{}, err
	}
	var ids []int64
	for _, t := range detail.Targets {
		if (t.Status == TargetFailed || t.Status == TargetCancelled) && slices.Contains(candidates, t.InstanceID) {
			ids = append(ids, t.InstanceID)
		}
	}

	if len(ids) == 0 {
		return Collection{}, ErrConflict
	}
	return s.CreateCollection(ctx, actor, CollectionInput{RequestKey: requestKey, Kind: CollectCapture, InstanceIDs: ids, BatchKey: detail.BatchKey, retryOf: &detail.ID, attempt: detail.Attempt + 1})
}

// Within an HA cluster each policy context has its own plan and capture target set.
// The lowest active instance ID identifies the shared plan in both the API and console.
func collectionMembers(db *gorm.DB, inst Instance) ([]int64, error) {
	if inst.ClusterID == nil || inst.PolicyContextID == 0 || inst.DeviceID == nil || inst.ArchivedAt != nil {
		return []int64{inst.ID}, nil
	}
	var ids []int64
	err := db.Model(&Instance{}).Where("cluster_id=? AND policy_context_id=? AND archived_at IS NULL AND device_id IS NOT NULL", *inst.ClusterID, inst.PolicyContextID).
		Order("id").Pluck("id", &ids).Error
	if err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, ErrInstanceNotFound
	}
	return ids, nil
}

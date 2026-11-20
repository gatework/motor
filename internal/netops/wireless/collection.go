package wireless

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/hibiken/asynq"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/gatework/motor/internal/platform/database"
	"github.com/gatework/motor/internal/platform/page"
	"github.com/gatework/motor/internal/platform/task"
)

// maxAPSelection bounds the APs one LLDP collection signs in to.
const maxAPSelection = 200

// CollectInput requests a collection. Without dimensions the controller's
// default dimensions are read; LLDP requires the APs to sign in to.
type CollectInput struct {
	RequestKey string   `json:"requestKey" binding:"omitempty,uuid"`
	Dimensions []string `json:"dimensions" binding:"max=5,dive,oneof=access_points radios bsses clients lldp"`
	APNames    []string `json:"apNames" binding:"max=200,dive,required,max=255"`
}

// CollectionFilter selects a controller's collections.
type CollectionFilter struct {
	page.Query

	Status CollectionStatus `form:"status"`
}

type collectPayload struct {
	CollectionID int64 `json:"collectionId"`
}

// Collect queues a collection of controller id requested by actor. A
// repeated request key returns the collection it created.
func (s *Service) Collect(ctx context.Context, actor, id int64, in CollectInput) (Collection, error) {
	if _, err := s.controller(ctx, id); err != nil {
		return Collection{}, err
	}
	dims, aps, err := s.selection(ctx, id, in)
	if err != nil {
		return Collection{}, err
	}
	if in.RequestKey != "" {
		var prior []Collection
		if err := s.db.WithContext(ctx).Where("requested_by = ? AND request_key = ?", actor, in.RequestKey).
			Limit(1).Find(&prior).Error; err != nil {
			return Collection{}, fmt.Errorf("wireless: find request: %w", err)
		}
		if len(prior) == 1 {
			p := prior[0]
			if p.ControllerID != id || !slices.Equal(p.Dimensions, dims) || !slices.Equal(p.APNames, aps) {
				return Collection{}, ErrKeyReused
			}
			return p, nil
		}
	}
	c := Collection{
		ControllerID: id, Status: CollectionQueued, Trigger: TriggerManual,
		Dimensions: dims, APNames: aps, RequestKey: in.RequestKey, RequestedBy: &actor,
		Results: []DimensionResult{}, CreatedAt: s.now(),
	}
	if err := s.queue(ctx, &c); err != nil {
		return Collection{}, err
	}
	return c, nil
}

// Collections returns one page of a controller's collections, newest first.
func (s *Service) Collections(ctx context.Context, id int64, f CollectionFilter) (page.Result[Collection], error) {
	if _, err := s.controller(ctx, id); err != nil {
		return page.Result[Collection]{}, err
	}
	q := s.db.WithContext(ctx).Model(&Collection{}).Where("controller_id = ?", id)
	if f.Status != "" {
		q = q.Where("status = ?", f.Status)
	}
	res, err := database.Paginate[Collection](q.Order("id DESC"), f.Query)
	if err != nil {
		return page.Result[Collection]{}, fmt.Errorf("wireless: collections %d: %w", id, err)
	}
	return res, nil
}

// Collection returns one collection of controller id.
func (s *Service) Collection(ctx context.Context, id, collectionID int64) (Collection, error) {
	var c Collection
	err := s.db.WithContext(ctx).Take(&c, "id = ? AND controller_id = ?", collectionID, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Collection{}, ErrCollectionNotFound
	}
	if err != nil {
		return Collection{}, fmt.Errorf("wireless: collection %d: %w", collectionID, err)
	}
	return c, nil
}

// queue inserts a queued collection and enqueues its task. A collection
// already queued or running for the controller is a conflict.
func (s *Service) queue(ctx context.Context, c *Collection) error {
	if err := s.db.WithContext(ctx).Create(c).Error; err != nil {
		if database.IsDuplicate(err) {
			return ErrCollectionActive
		}
		return fmt.Errorf("wireless: create collection: %w", err)
	}
	if err := s.enqueue(ctx, c.ID); err != nil {
		finished := s.now()
		update := map[string]any{"status": CollectionFailed, "error_code": "enqueue_failed", "finished_at": finished}
		if uerr := s.db.WithContext(context.WithoutCancel(ctx)).Model(&Collection{}).
			Where("id = ? AND status = ?", c.ID, CollectionQueued).Updates(update).Error; uerr != nil {
			return errors.Join(err, fmt.Errorf("wireless: fail collection %d: %w", c.ID, uerr))
		}
		return err
	}
	return nil
}

// enqueue sends the collection task. The task ID collapses duplicates while
// a task for the row exists.
func (s *Service) enqueue(ctx context.Context, id int64) error {
	b, err := json.Marshal(collectPayload{CollectionID: id})
	if err != nil {
		return fmt.Errorf("wireless: encode collection: %w", err)
	}
	_, err = s.tasks.EnqueueContext(ctx, asynq.NewTask(TypeCollect, b),
		asynq.Queue(task.QueueDefault), asynq.MaxRetry(collectRetries), asynq.TaskID(collectTaskID(id)),
		asynq.Timeout(s.cfg.CollectTimeout))
	if err != nil && !errors.Is(err, asynq.ErrTaskIDConflict) {
		return fmt.Errorf("wireless: enqueue collection %d: %w", id, err)
	}
	return nil
}

// selection normalises the requested dimensions and APs. LLDP needs AP
// inventory, so it brings access_points along.
func (s *Service) selection(ctx context.Context, id int64, in CollectInput) (pq.StringArray, pq.StringArray, error) {
	want := map[string]bool{}
	for _, d := range in.Dimensions {
		if !slices.Contains(storedDimensions, d) {
			return nil, nil, ErrDimension
		}
		want[d] = true
	}
	if len(want) == 0 {
		for _, d := range storedDimensions {
			want[d] = d != DimLLDP
		}
	}
	if want[DimLLDP] {
		want[DimAccessPoints] = true
	}
	dims := pq.StringArray{}
	for _, d := range storedDimensions {
		if want[d] {
			dims = append(dims, d)
		}
	}
	aps := pq.StringArray{}
	for _, n := range in.APNames {
		if n = strings.TrimSpace(n); n != "" && !slices.Contains(aps, n) {
			aps = append(aps, n)
		}
	}
	if want[DimLLDP] != (len(aps) > 0) || len(aps) > maxAPSelection {
		return nil, nil, ErrAPSelection
	}
	if len(aps) > 0 {
		var n int64
		if err := s.db.WithContext(ctx).Model(&AccessPoint{}).
			Where("controller_id = ? AND present AND name IN ?", id, []string(aps)).Count(&n).Error; err != nil {
			return nil, nil, fmt.Errorf("wireless: check aps: %w", err)
		}
		if n != int64(len(aps)) {
			return nil, nil, ErrAPSelection
		}
		slices.Sort(aps)
	}
	return dims, aps, nil
}

func collectTaskID(id int64) string { return "wireless-collect-" + strconv.FormatInt(id, 10) }

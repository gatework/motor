package fabric

import (
	"context"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"

	fabricdevice "github.com/gatework/fabric/device"
	"github.com/gatework/fabric/observation"
)

// invalidateObservations runs in the write-intent transaction, before a
// command can leave Motor. Recovery can never mistake pre-write observations
// for proof about a possibly changed device, even after a worker crash.
func invalidateObservations(tx *gorm.DB, scope TargetScope, now time.Time) error {
	res := tx.Exec(`INSERT INTO fabric_refreshes
		(device_id, fabric_id, member_generation, identity_generation, invalidated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (device_id) DO UPDATE SET
			fabric_id = EXCLUDED.fabric_id, member_generation = EXCLUDED.member_generation,
			identity_generation = EXCLUDED.identity_generation, pending = true,
			invalidated_at = greatest(fabric_refreshes.invalidated_at, EXCLUDED.invalidated_at)`,
		scope.Target.ID, scope.FabricID, scope.TargetMember, scope.Target.Generation, now)
	if res.Error != nil {
		return fmt.Errorf("fabric: invalidate observations: %w", res.Error)
	}
	if res.RowsAffected != 1 {
		return ErrChangeConflict
	}
	return nil
}

// acknowledgeRefresh requires fresh configuration and every table required
// by the same SDK health gate as the write. Optional and unsupported probes
// cannot force a permanent retry. Older values remain behind the cutoff.
func acknowledgeRefresh(tx *gorm.DB, c Collection, tg CollectionTarget, cfg *fabricdevice.Config) error {
	dims := []string{string(fabricdevice.DimConfig)}
	for _, dim := range observation.HealthDimensions(cfg) {
		dims = append(dims, string(dim))
	}
	// Most collections have no pending refresh, so zero rows is normal.
	if err := tx.Exec(`UPDATE fabric_refreshes r SET pending = false
		WHERE r.pending AND r.device_id = ? AND r.fabric_id = ? AND r.member_generation = ? AND r.identity_generation = ?
		AND (SELECT count(*) FROM fabric_observations o
			WHERE o.device_id = r.device_id AND o.collection_id = ? AND o.dimension IN ?
				AND o.observed_at > r.invalidated_at AND o.status = 'complete') = ?`,
		tg.DeviceID, c.FabricID, tg.MemberGeneration, tg.IdentityGeneration, c.ID, dims, len(dims)).Error; err != nil {
		return fmt.Errorf("fabric: finish post-change refresh: %w", err)
	}
	return nil
}

// recoverRefreshes repairs a missed post-write enqueue, including when a
// narrower collection was already queued. Only read jobs are retried. Bound
// the rate after an unsuccessful full collection even for disabled schedules.
func (s *Service) recoverRefreshes(ctx context.Context) error {
	var ids []int64
	err := s.db.WithContext(ctx).Raw(`SELECT DISTINCT r.fabric_id
		FROM fabric_refreshes r
		JOIN fabric_members m ON m.device_id = r.device_id AND m.fabric_id = r.fabric_id AND m.generation = r.member_generation
		JOIN devices d ON d.id = r.device_id AND d.identity_generation = r.identity_generation AND NOT d.identity_conflict
		WHERE r.pending AND d.status = 'active'
		AND NOT EXISTS (SELECT 1 FROM device_leases l WHERE l.device_id = r.device_id)
		AND NOT EXISTS (SELECT 1 FROM fabric_collections c WHERE c.fabric_id = r.fabric_id
			AND (c.status IN ('queued','running') OR
				(c.mode = 'all' AND c.created_at >= r.invalidated_at AND c.created_at > ?)))
		ORDER BY r.fabric_id`, s.now().Add(-5*time.Minute)).Scan(&ids).Error
	if err != nil {
		return fmt.Errorf("fabric: find pending refreshes: %w", err)
	}
	var failures []error
	for _, id := range ids {
		if _, err := s.queueCollection(ctx, id, ModeAll, TriggerChange, nil, nil); err != nil && !errors.Is(err, ErrCollectionRunning) {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

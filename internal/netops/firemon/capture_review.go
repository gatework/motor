package firemon

import (
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"
)

// VerifyCapturedResult checks an actual successful collection which started
// after the uncertain execution. Imported configurations and observations from
// a previous HA representative do not certify execution on the selected device.
func VerifyCapturedResult(tx *gorm.DB, p ReviewedChange, since time.Time) (int64, error) {
	if p.Expected == "" || p.InstanceID <= 0 || p.DeviceID <= 0 || p.PolicyContextID <= 0 || since.IsZero() {
		return 0, errUnverified
	}
	var evidence struct{ ID int64 }
	err := tx.Raw(`SELECT s.id FROM firemon_instances i
        JOIN firemon_clusters c ON c.id=i.cluster_id AND c.retired_at IS NULL
        JOIN firemon_appliances a ON a.id=c.active_appliance_id AND a.cluster_id=c.id AND a.device_id=i.device_id AND a.state='managed'
        JOIN firemon_snapshots s ON s.id=i.current_snapshot_id AND s.instance_id=i.id
        JOIN firemon_collection_targets t ON t.snapshot_id=s.id AND t.instance_id=i.id AND t.device_id=i.device_id
        JOIN firemon_collections job ON job.id=t.collection_id AND job.kind='capture'
        WHERE i.id=? AND i.device_id=? AND i.policy_context_id=? AND i.archived_at IS NULL AND i.vendor=? AND i.context=?
            AND s.vendor=i.vendor AND s.context=i.context AND s.complete AND s.diagnostic_count=0 AND s.semantic_digest=?
            AND i.last_origin='capture' AND t.status='succeeded' AND t.started_at>? AND t.finished_at IS NOT NULL
            AND (i.last_incomplete_capture_at IS NULL OR i.last_incomplete_capture_at<t.started_at)
            AND a.observed_role<>'standby' AND (NOT ? OR (a.observed_role='active' AND a.observed_at>?))
        ORDER BY t.finished_at DESC LIMIT 1 FOR SHARE OF i,c,a,s,t`, p.InstanceID, p.DeviceID, p.PolicyContextID, p.Vendor, p.Context, p.Expected, since, p.HA, since).Take(&evidence).Error
	if errors.Is(err, gorm.ErrRecordNotFound) || (err == nil && evidence.ID == 0) {
		return 0, errUnverified.WithMessage("需要执行结束后由当前主用设备成功采集的完整快照，且配置须与批准的预期结果一致")
	}
	if err != nil {
		return 0, fmt.Errorf("firemon: confirm captured result: %w", err)
	}
	return evidence.ID, nil
}

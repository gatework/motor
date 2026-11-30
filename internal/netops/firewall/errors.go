package firewall

import (
	"errors"
	"fmt"

	"gorm.io/gorm"

	"github.com/gatework/motor/internal/platform/apperr"
	"github.com/gatework/motor/internal/platform/database"
)

// Errors returned by the firewall package.
var (
	ErrDomainNotFound     = apperr.New(apperr.KindNotFound, "firewall.domain_not_found", "网络域不存在")
	ErrDomainTaken        = apperr.New(apperr.KindConflict, "firewall.domain_taken", "网络域名称已存在")
	ErrDomainInUse        = apperr.New(apperr.KindConflict, "firewall.domain_in_use", "网络域仍被防火墙或查询使用")
	ErrDomainDefault      = apperr.New(apperr.KindConflict, "firewall.domain_default", "默认网络域不能删除")
	ErrInstanceNotFound   = apperr.New(apperr.KindNotFound, "firewall.instance_not_found", "防火墙不存在")
	ErrInstanceTaken      = apperr.New(apperr.KindConflict, "firewall.instance_taken", "该设备的此上下文已登记为防火墙")
	ErrNotFirewall        = apperr.New(apperr.KindInvalid, "firewall.not_firewall", "设备的类型或角色不是防火墙")
	ErrDeviceNotFound     = apperr.New(apperr.KindInvalid, "firewall.device_not_found", "设备不存在")
	ErrVendor             = apperr.New(apperr.KindInvalid, "firewall.vendor_unsupported", "不支持的防火墙厂商，或无法从台账推断")
	ErrZoneUnknown        = apperr.New(apperr.KindInvalid, "firewall.zone_unknown", "当前快照中没有该安全域")
	ErrNetworkInvalid     = apperr.New(apperr.KindInvalid, "firewall.network_invalid", "网段格式不正确")
	ErrConflict           = apperr.New(apperr.KindConflict, "firewall.version_conflict", "数据已被修改，请刷新后重试")
	ErrApplianceNotFound  = apperr.New(apperr.KindNotFound, "firewall.appliance_not_found", "防火墙设备不存在")
	ErrApplianceState     = apperr.New(apperr.KindConflict, "firewall.appliance_state", "防火墙设备当前状态不允许此操作")
	ErrOnboardInput       = apperr.New(apperr.KindInvalid, "firewall.onboard_input", "请核对纳管的集群与成员")
	ErrClusterNotFound    = apperr.New(apperr.KindNotFound, "firewall.cluster_not_found", "防火墙集群不存在")
	ErrClusterTaken       = apperr.New(apperr.KindConflict, "firewall.cluster_taken", "网络域内已有同名集群")
	ErrClusterDomain      = apperr.New(apperr.KindInvalid, "firewall.cluster_domain", "同一策略上下文的成员必须属于同一网络域")
	ErrActiveMember       = apperr.New(apperr.KindConflict, "firewall.active_member", "请先将主设备切换到其他成员")
	ErrNotActive          = apperr.New(apperr.KindConflict, "firewall.not_active", "该防火墙是集群备机，只有主设备参与策略查询、设计与下发")
	ErrRegistration       = apperr.New(apperr.KindInvalid, "firewall.registration", "请核对管理 IP、设备名称与厂商")
	ErrOfflineName        = apperr.New(apperr.KindInvalid, "firewall.offline_name", "请输入离线防火墙名称")
	ErrOfflineInstance    = apperr.New(apperr.KindInvalid, "firewall.offline_instance", "离线实例不支持设备操作")
	ErrSnapshotNotFound   = apperr.New(apperr.KindNotFound, "firewall.snapshot_not_found", "快照不存在")
	ErrObjectNotFound     = apperr.New(apperr.KindNotFound, "firewall.object_not_found", "对象不存在")
	ErrKind               = apperr.New(apperr.KindInvalid, "firewall.kind_invalid", "不支持的对象类型")
	ErrImportNotFound     = apperr.New(apperr.KindNotFound, "firewall.import_not_found", "导入任务不存在")
	ErrConfigEmpty        = apperr.New(apperr.KindInvalid, "firewall.config_empty", "配置内容为空")
	ErrConfigTooLarge     = apperr.New(apperr.KindInvalid, "firewall.config_too_large", "配置超过大小限制")
	ErrConfigInvalid      = apperr.New(apperr.KindInvalid, "firewall.config_invalid", "配置无法解析")
	ErrCollectionNotFound = apperr.New(apperr.KindNotFound, "firewall.collection_not_found", "采集任务不存在")
	ErrTooManyTargets     = apperr.New(apperr.KindInvalid, "firewall.too_many_targets", "一次采集的防火墙数量超出限制")
	ErrRequestNotFound    = apperr.New(apperr.KindNotFound, "firewall.request_not_found", "访问需求不存在")
	ErrRows               = apperr.New(apperr.KindInvalid, "firewall.rows_invalid", "需求行无效")
	ErrAnalysisNotFound   = apperr.New(apperr.KindNotFound, "firewall.analysis_not_found", "分析任务不存在")
	ErrAnalysisNotReady   = apperr.New(apperr.KindConflict, "firewall.analysis_not_ready", "分析尚未成功完成")
	ErrDraftNotFound      = apperr.New(apperr.KindNotFound, "firewall.draft_not_found", "设计草稿不存在")
	ErrKeyReused          = apperr.New(apperr.KindConflict, "firewall.request_key_reused", "请求标识已用于不同内容")
	ErrNotCancellable     = apperr.New(apperr.KindConflict, "firewall.not_cancellable", "任务已结束")
	ErrArchived           = apperr.New(apperr.KindConflict, "firewall.instance_archived", "实例已归档，仅可查看历史证据")
	ErrScopeReview        = apperr.New(apperr.KindConflict, "firewall.scope_review", "历史成员的保护范围不一致，请核对并确认策略上下文设置")
	ErrBusy               = apperr.New(apperr.KindConflict, "firewall.busy", "任务仍在进行，请稍后再试")
)

// notFound maps gorm's not-found error to missing and wraps the rest.
func notFound(err error, missing error, what string) error {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return missing
	}
	return fmt.Errorf("firewall: %s: %w", what, err)
}

// writeError maps unique and foreign-key violations to classified errors;
// a nil mapping leaves that violation unclassified.
func writeError(err, duplicate, foreign error, what string) error {
	switch {
	case duplicate != nil && database.IsDuplicate(err):
		return duplicate
	case foreign != nil && database.IsForeignKey(err):
		return foreign
	}
	return fmt.Errorf("firewall: %s: %w", what, err)
}

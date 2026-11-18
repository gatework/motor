package wireless

import "github.com/gatework/motor/internal/platform/apperr"

// Errors returned by the wireless package.
var (
	ErrControllerNotFound = apperr.New(apperr.KindNotFound, "wireless.controller_not_found", "无线控制器不存在")
	ErrAPNotFound         = apperr.New(apperr.KindNotFound, "wireless.ap_not_found", "AP 不存在")
	ErrClientNotFound     = apperr.New(apperr.KindNotFound, "wireless.client_not_found", "无线客户端不存在")
	ErrCollectionNotFound = apperr.New(apperr.KindNotFound, "wireless.collection_not_found", "采集任务不存在")
	ErrConflict           = apperr.New(apperr.KindConflict, "wireless.version_conflict", "AP 信息已被修改，请刷新后重试")
	ErrCollectionActive   = apperr.New(apperr.KindConflict, "wireless.collection_active", "该控制器已有采集任务在排队或运行")
	ErrKeyReused          = apperr.New(apperr.KindConflict, "wireless.request_key_reused", "请求标识已用于不同内容")
	ErrDimension          = apperr.New(apperr.KindInvalid, "wireless.dimension_invalid", "不支持的采集维度")
	ErrAPSelection        = apperr.New(apperr.KindInvalid, "wireless.ap_selection_invalid", "采集 LLDP 时必须选择本控制器现有的 AP，且只能在采集 LLDP 时选择 AP")
	ErrNeighborDevice     = apperr.New(apperr.KindInvalid, "wireless.neighbor_device_invalid", "关联的交换机不存在")
	ErrExportKind         = apperr.New(apperr.KindInvalid, "wireless.export_kind_invalid", "不支持的导出类型")
	ErrImport             = apperr.New(apperr.KindInvalid, "wireless.import_invalid", "导入内容无效")
	ErrImportRejected     = apperr.New(apperr.KindConflict, "wireless.import_rejected", "导入内容有错误或已过期，请重新预览")
)

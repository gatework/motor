package fabric

import "github.com/gatework/motor/internal/platform/apperr"

// Errors returned by the fabric package.
var (
	ErrNotFound      = apperr.New(apperr.KindNotFound, "fabric.not_found", "Fabric 不存在")
	ErrConflict      = apperr.New(apperr.KindConflict, "fabric.version_conflict", "Fabric 已被修改，请刷新后重试")
	ErrCodeTaken     = apperr.New(apperr.KindConflict, "fabric.code_taken", "Fabric 编码已存在")
	ErrCodeInvalid   = apperr.New(apperr.KindInvalid, "fabric.code_invalid", "Fabric 编码只能包含字母、数字、下划线和连字符")
	ErrInUse         = apperr.New(apperr.KindConflict, "fabric.in_use", "Fabric 仍被归属规则或成员引用，不能删除")
	ErrRulesConflict = apperr.New(apperr.KindConflict, "fabric.rules_version_conflict", "归属规则已被修改，请刷新后重试")
	ErrRuleInvalid   = apperr.New(apperr.KindInvalid, "fabric.rule_invalid", "归属规则无效")

	ErrDeviceNotFound  = apperr.New(apperr.KindNotFound, "fabric.device_not_found", "设备不存在")
	ErrMemberConflict  = apperr.New(apperr.KindConflict, "fabric.member_version_conflict", "设备归属已被修改，请刷新后重试")
	ErrMemberRole      = apperr.New(apperr.KindInvalid, "fabric.member_role", "只有 Leaf、Border、Spine 设备可以加入 Fabric")
	ErrNoMembers       = apperr.New(apperr.KindConflict, "fabric.no_members", "Fabric 没有成员设备")
	ErrKeyReused       = apperr.New(apperr.KindConflict, "fabric.request_key_reused", "请求标识已用于不同内容")
	ErrEndpointKeyword = apperr.New(apperr.KindInvalid, "fabric.endpoint_keyword", "请输入完整的 MAC 地址、IP 地址或网段")

	ErrCollectionNotFound = apperr.New(apperr.KindNotFound, "fabric.collection_not_found", "采集记录不存在")
	ErrCollectionRunning  = apperr.New(apperr.KindConflict, "fabric.collection_running", "该 Fabric 已有采集在进行")

	ErrChangeNotFound       = apperr.New(apperr.KindNotFound, "fabric.change_not_found", "变更不存在")
	ErrChangeConflict       = apperr.New(apperr.KindConflict, "fabric.change_version_conflict", "变更已被修改，请刷新后重试")
	ErrChangesDisabled      = apperr.New(apperr.KindUnavailable, "fabric.changes_disabled", "Fabric 变更执行未启用")
	ErrChangeNotDraft       = apperr.New(apperr.KindConflict, "fabric.change_not_draft", "变更已提交执行")
	ErrChangeNotCancellable = apperr.New(apperr.KindConflict, "fabric.change_not_cancellable", "变更已结束")
	ErrSource               = apperr.New(apperr.KindInvalid, "fabric.change_source_invalid", "标准设备不可用")
	ErrTargets              = apperr.New(apperr.KindInvalid, "fabric.change_targets_invalid", "目标设备无效")
	ErrTargetsNotReady      = apperr.New(apperr.KindConflict, "fabric.change_targets_not_ready", "部分目标设备不能执行该变更")
)

# Netdisco、Zabbix 与 Fabric 调用链审查

审查范围从两个数据源的客户端，经过库存、专线和 Fabric 采集，直到 Motor 的变更执行与结果恢复。按误写风险、误判风险、工程维护成本安排修复。版本与上线步骤见[迁移指南](assurance.md)。

## 优先处理的误写风险

| 场景 | 改动与边界 | 回归依据 |
| --- | --- | --- |
| 同一管理地址更换设备，后台同步覆盖原序列号，旧审批继续命中 | `device/sync.go` 保留冲突，`device/identity.go` 独立确认和递增代次。`access.Identity` 同时绑定连接版本和实际传输参数。通用部署和 Fabric 均在写前锁定核对 | `TestIdentityConfirmation`、`TestIdentityGuardAtIntent` |
| 设备换组后再移回，旧观测和迟到结果重新参与决策 | 设备身份和成员关系分别计代。采集尝试按批次记录，发布时检查成员代次和时间顺序 | `TestCollection_AssignmentRoundTrip`、`TestObservationPublicationOrder` |
| 标准叶交换机审批后发生变化，后续目标证据丢失 | `review.CheckSource` 从现场配置重建来源。先预检全批，再对单台目标复查。短事务只包围身份、审批、租约、证据范围和写入意图 | `TestBatchRejectsReassignedSource`、`TestBatchChecksEveryTargetBeforeWriting` |
| 预检与写入间激活已存在的专线，未改变设备外键 | `assurance.circuitEnds` 在意图事务中锁定关联设备的不同状态专线，再筛选在用端。绑定新增和设备替换均受设备行锁保护 | `TestRecheckSerializesCircuitActivation` 在另一连接执行 NOWAIT 行锁竞争 |
| 已确认配置正确，但 NVE 对等关系丢失、接口掉线或必要端点离开 | `observation.VerifyHealth` 比较运行态。`fabric.postcheck` 在外部等待前保存回读结论，超时停止后续目标，后续规划校验同一 Fabric 和 VNI 的复核记录 | `TestBusinessFailureStopsVerifiedBatch`、`TestJointEndpointReview`、`TestWorkerLostAfterConfigurationCheckpoint` |

## 数据可信度

| 场景 | 处理 |
| --- | --- |
| 发现 API 丢弃过滤条件，分页重复设备，活动标记为空 | SDK 在输出前核对查询参数、返回身份和可见范围。Motor 分页完成后再提交库存。未知活动状态不能证明端点仍在线。 |
| MAC 表远端路径、对端学习、共享 IP 和本地接入混用 | 保留 Fabric、设备、VLAN、VNI、VRF、聚合成员、观测时间和来源。配置承载关系与实际转发路径分开表示。冲突路径保留给人工判断。 |
| 相同接口名出现在不同管理地址、模板或发现规则 | 限定 SNMP 主机地址和端点数量，核对技术模板、接口标签、键、角色和 ifIndex。同一个 Host 下多个 SNMP 端点暂不自动关联，手工指定也需要证明唯一归属。 |
| 缺失采样被当作零，跨小时查询包含窗口外峰值 | 专线批量查询并独立返回各方向状态。完整小时采用趋势，首尾不完整小时回到历史值。非法、过期、缺口和截断可分别判断。 |
| 告警发生在写入到回读之间，又在轮询前恢复 | 事件窗口从写入开始，采样刷新以回读结束为界。未恢复问题不受窗口起点限制。已确认故障优先于缺失证据。 |
| 慢查询和锁等待消耗证据有效期 | 每个来源记录最早必需采样时间。整轮完成后以及写入意图提交前再检查时效。 |

## Go 代码分工

- `go-netdisco` 和 `go-zabbix` 负责协议、类型化身份、观测组合和数据完整性。不会依赖 Motor 的审批规则。
- `fabric/observation` 解析和比较观测，`fabric/review` 负责不可变计划和来源一致性。独立 CLI 不引入外部监控依赖。
- `motor/internal/netops/assurance` 持有绑定、诊断任务、证据判定和只读轮询。`module.go` 注入 Fabric 定位函数和权限检查。Gin 绑定与数据库写入分开，异步任务负载只含记录 ID。
- `motor/internal/netops/fabric` 编排实时探测和变更。`access` 负责跨写入入口共享的设备身份和租约。配置指纹、业务结论及操作者意见分开留痕。

## 现场验收重点

1. 用现场真实模板的脱敏导出核对技术名、接口标签、LLD 继承链和角色键。模板继承不完整或监控账号权限不足时检查拒绝原因。
2. 用实际时区、时钟偏差、发现周期和端到端接口采样延迟确定有效期和轮询预算。若发现周期长于窗口，选择人工复核或调整窗口。不要循环触发发现。
3. 选取一个双归属端点和一条 A/Z 专线，分别测试正确路径、聚合成员故障、端口迁移、旧样本、严重问题恢复、审批过期和取消。确认其他 VNI 不受同一复核记录影响。
4. 现场设备身份仍依赖库存事实、可读管理地址和连接器主机密钥策略。设备未上报序列号时无法仅凭 IP 证明物理设备未更换。外部来源也没有跨系统事务，故保留来源和时间并在不确定时停止。

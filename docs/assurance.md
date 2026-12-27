# 联合诊断与 Fabric 变更升级指南

适用于 Motor v0.7.0、数据库迁移 42、Fabric SDK 审阅文档格式 3。接口前缀为 `/api/v1/netops`，字段和权限详见 [OpenAPI](netops.openapi.yaml) 与 [能力目录](capabilities.md)。

## 适用边界

| 入口 | 写入保护 | 复核 |
| --- | --- | --- |
| Motor Fabric 变更 | 独立审批、窗口、权限、设备和成员代次、标准叶交换机、配置指纹、运行态与受影响端口证据 | 配置回读、实时运行态对比、必需监控和发现证据 |
| 通用脚本部署 | 在准备和写入时比对同一设备、连接与代次，保留原有审批、租约和脚本限制 | 保留原有执行回执 |
| 独立 Fabric CLI | 保留本地配置、检查点和审批语义 | 不需要 Motor、Netdisco 或 Zabbix 在线 |

变更仅支持 SDK 能验证的增量。`svi_acl` 继续返回不可用。Netdisco 仅作为库存来源时，设备同步时间不会单独触发写后等待。已绑定的端口或端点有独立的时效约束。

## 构建与依赖

发布验收使用 [go.mod](../go.mod) 中锁定的 SDK。先配置独立测试实例的 `MOTOR_TEST_DATABASE_URL` 与 `MOTOR_TEST_REDIS_ADDR`，再在 Motor 目录执行 `GOWORK=off make check`。测试会创建、清理 PostgreSQL schema 并清空测试 Redis。缺少连接设置时部分集成测试会跳过。

SDK 的 `review.Plan.Segment()` 给出已审阅的区域、VNI、目标 VLAN 与 VRF。Motor 把这些信息、执行归属和成员代次纳入审批摘要。格式 2 及更早的文档只可用于历史查询，必须重新预览和审批。

| 调用方 | 升级要点 |
| --- | --- |
| go-netdisco | 用 `Ports.Observe` 读取一个明确的设备和接口。活动状态保留未知，原始搜索结果须核对设备和端口。过滤条件被丢弃、重复身份和不完整响应均可报错。详见该仓库 `docs/migration.md`。 |
| go-zabbix | 新建客户端显式选择 `Version74` 或 `Version80`。使用类型化的 HostID 和 ItemID。`Metrics.Observe` 查询采样和事件，`TrafficBatch` 区分缺口、非法值和截断，保留真实零值。自定义监控数据源要返回监控与维护状态。详见该仓库 `MIGRATION.md`。 |
| fabric | `review.CheckSource` 复查标准设备，`observation.HealthDimensions` 和 `VerifyHealth` 检查运行态。读取命令行 JSON 的严格解码器先兼容可选的 `bundles`。详见该仓库 `docs/adr/0016-domain-and-review.md`。 |
| Motor API | 监控 ID 继续使用 JSON 字符串。流量序列含 `missing`、`invalid`、`truncated`。端点查询新增 `vlan`、`vni`、`vrf` 过滤及 `missing` 列表。审批展示 `reviewDigest` 和各目标的 `assuranceScope`，终态分别展示 `verified`、`runtimeResult` 和 `businessResult`。 |

## 数据库与切换

1. 关闭新写入并排空执行中的任务。核对 `fabric_changes`、`deployment_targets`、`device_leases` 和 `fabric_locks`。已下发但结论不明的设备按原版本人工核查。停止旧 worker 和 API，备份数据库和现有配置。
2. 执行 `motor migrate status` 并记录当前版本。执行 `motor migrate up`、`motor seed` 并确认已达 42。先保持 `fabric.changes_enabled` 和 `deploy.enabled` 关闭。API、worker 使用同一版本、来源、时区和轮询配置。
3. 同步设备，检查冲突和重复地址。逐台明确执行归属，再对每个 Fabric 重新执行完整采集。旧证据、旧计划与旧部署保持可查。旧计划及缺少身份快照的部署不能继续执行，按新身份重新预览和审批。
4. 盘点在用专线两端的设备与接口。没有设备或接口的历史记录无法自动归入影响范围，应先补齐。用联合诊断验证绑定，逐个处理待确认、歧义及换机后失效记录。确认 API 的 `/readyz`、权限目录和 worker 恢复任务正常。
5. 先在隔离环境执行一次已审批的单目标变更，检查配置、运行态、端口采样时间和复核记录，再按现场窗口启用写入。

| 迁移 | 数据语义 |
| --- | --- |
| 37 | 设备初始代次为 1。已知序列号冲突保留旧身份和待确认序列号。确认历史单独保存。 |
| 38 | 成员离开再加入会获得新代次。历史观测的代次 0 不用于当前证据。每批每维的尝试记录随采集历史清理。 |
| 39 | 从在用专线的 A/Z 端生成待确认绑定，合并常见 NX-OS 接口别名，保留原专线字段。 |
| 40 | 诊断按操作者和请求键去重。变更校验和人工意见追加保存。 |
| 41 | 新增通用部署身份快照、变更审阅摘要、目标范围和两类复核结果。历史授权不回填。 |
| 42 | 新增成员执行归属及所绑定的设备代次，默认未授权。端口 IP 绑定可选填 VRF。写入意图与目标观测失效时间在同一事务保存。 |

回退前停止新旧执行器，保存新产生的审批、身份确认、采集尝试、端口绑定、诊断和执行记录。未发生设备写入的演练环境可按 `motor migrate down` 每次回退一版，回到原有版本。回退 42 会删除归属和刷新状态，并使待执行审批与相关设备的当前证据失效。已经写入设备时应逐台对账、保留隔离标记并决定后续修复，数据库降级不会撤销设备配置。不要让旧 worker 接管新版本遗留的待执行任务。

## 执行归属与写后刷新

在重新采集前，具有 `network:fabric:edit` 权限的管理员先用 `GET /fabrics/members` 核对成员身份与版本，再用 `PUT /fabrics/members/{deviceId}` 手动指定归属。例如将版本 3 的成员交给 Motor 管理时，提交以下请求体。

```json
{"version":3,"source":"manual","fabricId":2,"execution_owner":"motor"}
```

自动归属、未指定或显式 `unassigned` 的成员只能读取。设备联系人 `owner` 不参与授权。移交前停止原执行器的写入并处理未决租约和隔离。先撤销原授权，再在接收方明确授权。两个系统不会互相同步授权。切换至 `cli` 后 Motor 拒绝执行，移交回来时仍需重新采集和审批。相同 IP 不同 VRF 时，业务校验只采用已审批 VRF 的学习记录，缺失或冲突的证据归为 `unknown`。

为端口绑定 IP 时，可在绑定请求中指定 `vrf` 区分重叠地址。名称区分大小写。绑定的 VRF 与目标计划不一致时，预览会阻止该目标。未限定 VRF 的发现仍会将同地址多 VRF 视为歧义。MAC 绑定按 VLAN 与端口核对。

写入意图会立即屏蔽目标的旧观测，写入前的评估和告警计数只在历史查询中保留。已有运行态采集排队时，恢复任务会在空闲后补排全量采集。配置或必要健康检查尚未采集完整时，恢复任务会在至少五分钟后再次安排只读补采。可选表的旧数据仍受失效时间限制。设备关闭会话失败时，即便回读成功仍须检查隔离和 `uncertain` 终态。请分别查看已确认的配置、运行态和业务结果。

## 诊断和绑定

向 `POST /assessments` 提交 UUID 请求键和一种查询。下例查询一台设备的端口。

```json
{"requestKey":"9b3a654a-170e-41ff-941a-5546d692a523","deviceId":42,"port":"Eth1/1"}
```

也可以提供 `circuitId`、`endpoint`（单个 IP 或 MAC，可附带 Fabric 和 VNI），或 `fabricId` 加 `vni`。端点和网段查询均可指定 `vlan` 与 `vrf`。按返回 ID 查询 `GET /assessments/{id}`。同一操作者用同一键重试会得到原任务，换参数须换键。任务只向外部系统发起读取。`partial` 表示覆盖不完整，不能据此断言没有端点。`complete` 表示诊断完整，仍须检查各项证据的结果。候选路径最多 200 条，IP 反查最多跟踪 32 个 MAC。请以 `observations` 中各维度的批次、时间和最近尝试为准，顶层 `collectionId` 仅标识主来源。

`network:assurance:query` 可发起诊断、读取本人结果和列出绑定。另有 `network:assurance:edit` 时，诊断可自动保存唯一、可验证的匹配。查询权限单独使用时匹配仅供查看。自动匹配不覆盖手工选择，歧义须人工处理。

- 通过设备管理 IP 查找 SNMP 主机。同一主机有多个 SNMP 端点时，即使人工选定主机也不能唯一证明设备归属，应先整理监控端点。核对模板继承链、接口名、发现规则、ifIndex、方向与单位。默认技术模板名为 `Cisco Nexus by SNMP`、`IF-MIB by SNMP` 和 `IF-MIB`。`zabbix.rules` 的显式技术名替换默认名单，`tag=ifNameLocal` 可追加现场标签。规则仍要求标准 IF-MIB 状态和流量键，现场自定义 OID 不会被猜测。
- `GET /port-bindings?deviceId=42` 查看代次和版本。`POST /port-bindings` 新建手工绑定，`PUT /port-bindings/{id}` 使用当前版本完整替换。只需某个来源时省略另一个来源。已有在用专线的方向和监控项必须一致。端点归属依赖 Netdisco 端口。
- 序列号冲突时核实现场设备，使用 `network:device:confirm-identity` 调用 `POST /devices/{id}/confirm-identity` 并提交版本、代次、待确认序列号和原因。持有租约或隔离中的设备不能确认。确认后设备回到 pending，重新同步、确认角色和接入、激活并重新采集，旧代次绑定须重新验证。

```json
{
  "deviceId":42,"generation":1,"port":"Ethernet1/1","version":0,
  "netdiscoPort":"Eth1/1","endpoint":"192.0.2.8",
  "hostId":"10084","items":{"in":"12001","out":"12002","status":"12003"}
}
```

## 放行与故障处置

预览从目标本地 VLAN 的 SVI、承载端口、聚合及成员推导影响范围。`requiredPorts` 为每台目标补充明确要求的端口，缺少有效绑定时不能生成可执行计划。范围外的数据源故障不影响写入。每个变更在第一条写命令前检查整批目标，执行到每台时再检查实时标准设备、目标配置与运行态。写入意图在短事务中确认租约、审批、取消状态、设备身份、成员及绑定版本。

- 时间戳必须有可靠来源。无偏移的 Netdisco 时间使用 `netdisco.time_zone` 指定的 IANA 时区。缺失、过期、未来时间和不完整覆盖均不能作为放行证据。默认最长证据年龄 5 分钟。
- 严重及灾难级未恢复问题、写入开始后的同级新故障、端口掉线和运行态退化阻断。判断只使用关联监控项的触发器。流量变化本身不触发阻断，数值零有效。
- 配置回读失败或写入结果不明走原有隔离流程。已回读成功时分别记录运行态和业务结果。业务采样必须晚于回读，缺少刷新时只读轮询，默认每 5 秒一次，最长 2 分钟。按现场发现周期调整 `fabric.review_interval`、`fabric.review_timeout` 和 `fabric.max_evidence_age`。不会提交发现任务、重复写命令或自动回滚。
- `GET /fabrics/changes/{changeId}/checks` 查看批前、写前、运行态、业务证据与人工记录。已验证配置后复核退化或超时会停止整批，余下目标取消。同一 Fabric 和 VNI 的新计划须先由具有 `network:fabric:approve` 的操作员通过 `POST /fabrics/changes/{changeId}/reviews` 提交非空 `reason`。复核仅记录处置意见，不恢复旧批次。重新采集后为剩余目标创建新请求并独立审批。

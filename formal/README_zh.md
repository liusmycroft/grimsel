# 形式化验证（`formal/`）

[English](README.md) | 简体中文

本目录包含 **Grimsel** 三层解耦多跳委托与白盒跨 Agent 信息流控制（IFC）状态机的 TLA+ 形式化规范及 TLC 有限模型检查配置：

- `DboxDelegIfc.tla`：三层状态机规范、核心安全不变式与非空洞可达性证人断言。
- `DboxDelegIfc.cfg`：TLC 主检查配置（`MaxHops = 3`、`MaxFanout = 1`、`MaxEpoch = 1`、`MaxBits = 2`、`MaxLog = 3`、`MaxSteps = 5`、`Tasks = {t1}`）。
- `DboxDelegIfc_Sensitivity.cfg`：多任务参数敏感性配置（`MaxSteps = 4`、`Tasks = {t1, t2}`），显式演练跨任务 `ActiveUnionPc` 活跃污点并集。

## TLA+ 三层解耦建模

规范通过白盒集合包含策略谓词将系统显式划分为三个正交层次：

1. **第一层：全局注册层（Global Registry）** — 仅声明客观事实：按快照代数索引的主体直接角色（`DirectRolesAt(gen)`）、角色继承有向无环图（`RoleParents`：`coder -> reviewer`、`deliverer -> env-redactor` / `EffectiveRolesAt(gen, a)`）、工作区与跨组委托关系、资源分类与业务标签（`ResourceConfTags`、`ResourceDefectTags`、`ResourceBizTags`）、对等节点映射（`PeerMap`）、共享外部存储（`SharedStores`）及类型化低带宽通道（`TypedChannels`）。
2. **第二层：运行时安全内核（Security Kernel）** — 维护客观安全状态：活跃任务并集 `(C, D)`（`ActiveUnionPc` / `EffectivePc`）、标签类别规范化投影、`(agent, epoch, channel)` 通道比特预算（仅当机密载荷非空时扣减）、单调对象版本号（`objVer`）、T4 溯源干净不变量（`KernelProvenanceClean`：降密与背书均要求干净独立的非溯源审批者，同时仅对 `taint:declassify` 要求请求者及溯源链无活跃完整性缺陷，从而允许干净审计者背书受污染生产者的产物）、一次性 `Release Approval` 的 `nonce` 消费（`usedNonces`）、受信 `DboxCtx`（始终填充 `res_tags`）/ `DboxTransition`（含 `from_integ_classes` 与 `removed_integ_classes`）投影，以及保留全部运行时污点/版本号/已消费 `nonce`/预算/撤销记录的 `Snapshot_v` 发布与回滚（`PublishBundle` / `RollbackBundle`）。
3. **第三层：白盒策略层（White-Box Policy）** — 直接消费内核投影的 `DboxCtx` 执行正向集合包含判定：在 `Verdict` 中基于传递角色 `EffectiveRolesAt(s.bundle.gen, a)` 执行常规 RBAC 授权、按快照代数切换外发边界正向白名单校验（`payload_conf_classes \subseteq ClearAt(s.bundle.gen, sink)` 且 `payload_integ_classes = {}`）、破坏性动作完整性守卫（`integ_classes = {}`）、基于 `res_conf` 的委托读保护，以及降密/背书内部 PDP 裁决（`transition.provenance_clean` 配合独立 `transition.approval_verified` 或非传递 `ctx.direct_roles` 及正向 `from_conf_classes` / `from_integ_classes` / `removed_integ_classes` 上界）。

## 验证的核心安全性质

模型在正常执行、崩溃重启、保留期日志裁剪与 `Snapshot_v` 发布/回滚场景下检验六条核心安全性质：

| 性质 | 不变式 | 验证目标 |
|---|---|---|
| T1 委托只能衰减 | `InvT1_DelegationAttenuation` | 委托放行的动作始终落在委托链作用域与全部上游主体权限的交集内 |
| T2 防截断绕过 | `InvT2_NoTruncation` | 强制委托（`require_delegation`）主体与持有活跃义务的主体无法通过直连路径绕过约束 |
| T3 污点单调传播 | `InvT3_TaintMonotonicity` | 机密性与完整性标签沿数据流单调增长，且在重启、日志裁剪与快照回滚后不丢失 |
| T4 强健脱敏与背书 | `InvT4_RobustDeclassification` | 每条降密/背书记录均满足内核溯源干净、非自降级/非 ambient 审批者，以及直接角色或验签通过的一次性 `Release Approval` 权限（不通过 `RoleParents` 继承） |
| T5 汇点非干扰 | `InvT5_SinkNoninterference` | 通过锁步自组合验证机密数据不会泄漏到白盒 `Clear` 集不含 `secret:env` 的低权限汇点（含 `gen = 1` 锁紧模式下的 `vault`） |
| T6 快照回滚状态守恒 | `InvT6_SnapshotRollbackPreservesState` | 模型发布（`gen: 0 -> 1`）与回滚（`gen: 1 -> 0`）在切换策略/注册表配置的同时，绝不重置对象版本号、已消费审批 `nonce`、`(agent, epoch, channel)` 通道比特预算与已撤销委托凭证 |

另配有 `TypeOK` 与 `InvLockstep` 辅助不变式检验状态良构性与双迹一致性，并通过 `DboxDelegIfc.tla` 底部的 13 条取反证人断言证实全部关键路径（含无直接 `env-redactor` 角色时的独立一次性审批降密 `NotReachApprovalDeclassify` 与快照回滚 `NotReachSnapshotRollback`）真实可达、非空洞成立。

## 使用 TLC 复现

需要 Java 11+ 与来自 [TLA+ Releases](https://github.com/tlaplus/tlaplus/releases) 的 `tla2tools.jar`，在 `formal/` 目录下执行：

```bash
# 1. 语法与语义检查（SANY）
java -cp tla2tools.jar tla2sany.SANY DboxDelegIfc.tla

# 2. 主配置有限模型穷举检查
java -XX:+UseParallelGC -Xmx4g -cp tla2tools.jar tlc2.TLC \
    -config DboxDelegIfc.cfg -workers auto -deadlock -cleanup DboxDelegIfc.tla

# 3. 多任务灵敏度配置有限模型检查
java -XX:+UseParallelGC -Xmx4g -cp tla2tools.jar tlc2.TLC \
    -config DboxDelegIfc_Sensitivity.cfg -workers auto -deadlock -cleanup DboxDelegIfc.tla
```

## 建模抽象与实现互补

TLA+ 模型在标准密码学不可伪造假设与已建模传播边前提下验证有界顺序状态机语义，其中以下建模抽象与实现层测试互补：

- `PeerMap` 作为注册表域占位项保留，对等节点主机名规范化与唯一性冲突校验由 `dbox-proto` 单元测试覆盖。
- `ConfClassOf` / `IntegClassOf` 在规范化类别标签上取恒等映射，层级标签到二段类别的投影逻辑由 `dbox-proto` 与 `grimsel-analyzer` 覆盖。
- `Commit` 采用同步原子提交抽象，崩溃恢复与部分写故障注入由 `bench/driver`（`ifc-fault`）及 `dbox-server` 持久化测试覆盖。
- `Endorse` 在有界模型中对完整性缺陷做全量清除并允许干净的独立审批者对受污染生产者的产物执行背书，局部背书单调性（`to_integ ⊆ from_integ` 且 `to_conf == from_conf`）由 `dbox-server` Step 3 内核不变量和 Rust 测试验证。
- 有界模型中 `PolicyDelegatedReadAllowed` 要求 `ctx.res_conf = {}`，而细粒度委托令牌 `clearance` 投影（`context.dbox.delegation.clearance`）与上游 `Cedar_nt` 缺失 `origin_group` 时的默认工作区回退由 `dbox-server` 及 Cedar Schema v2.1.0 实施，并由可执行对照测试 `delegated_read_bounded_clearance_parity_with_formal_spec` 验证。
- 模型中 `RequireDelegation[a3] = TRUE` 用于严格演练非 ambient 主体约束，而单机默认部署文件 `deploy/dbox-server/registry.toml` 将本地 `dbox-redactor` 守护进程设为 `require_delegation = false`。

## 模型覆盖矩阵

| 安全性质 / 契约 | TLA+ 规范（`DboxDelegIfc.tla`） | 运行时内核与 Rust 对照测试（`dbox-proto` / `dbox-server`） | 静态验证（`grimsel-analyzer`） |
|---|---|---|---|
| T1 委托衰减与 `origin_group` | 已建模（`InvT1_DelegationAttenuation`、`ChainPermOk`） | 链式 HMAC 衰减、`Cedar_nt` 上游校验、`origin_group` 绑定与默认回退（`deleg.rs`、`pdp.rs`） | 委托作用域与策略 Schema 校验 |
| T2 防截断绕过（非 ambient 与义务） | 已建模（`InvT2_NoTruncation`） | `require_delegation` 密钥/注册表强制校验与义务追踪（`deleg.rs`、`pdp.rs`） | 策略与注册表一致性静态检查 |
| T3 污点单调性与持久恢复 | 已建模（`InvT3_TaintMonotonicity`、`CrashRestart`、`PruneLog`） | `(C, D)` 双格、活跃任务并集、共享存储、类型化通道与分片持久化恢复（`taint.rs`） | 边界与符号 IFC 检查 |
| T4 强健脱敏与背书 | 已建模（`InvT4_RobustDeclassification`，背书全量清除） | 溯源隔离、发送前消息绑定与溯源持久化、一次性 HMAC `Release Approval`、局部背书单调性（`taint.rs`、`pdp.rs`） | `DboxTransition` Schema 与预设守卫检查 |
| T5 汇点非干扰与严格外发边界 | 已建模（`InvT5_SinkNoninterference`、`ClearAt`） | 基于 `payload_*_classes` 与 `res_tags` 的正向集合包含规则（`pdp.rs`、`schema.rs`） | 符号非干扰、`perimeter` 与 `analyze`（`cvc5`） |
| T6 快照回滚状态守恒 | 已建模（`InvT6_SnapshotRollbackPreservesState`） | 原子模型切换/回滚与 CAS 代数前置条件，保留版本号/nonce/预算/撤销状态（`engine.rs`、`pdp.rs`） | 规范模型包哈希与版本校验 |
| 委托读的有界 `DelegationToken.clearance` | 抽象为 `ctx.res_conf = {}`（`PolicyDelegatedReadAllowed`） | 内核 `clearance_ok` 检查与 `context.dbox.delegation.clearance` 投影（`deleg.rs`、对照测试 `delegated_read_bounded_clearance_parity_with_formal_spec`） | Cedar Schema v2.1.0（`DboxDelegation.clearance?`） |
| 文件完成审核生命周期（`operation:review_status`） | 有界 TLA+ 状态机范围之外 | 持久化 `FileCompletionStore`（`Pending`/`Ready`/`Clean`/`Scanning`/`Approved`/`Rejected`/`Superseded`/`Error`）、全量 `ready_count` 与 `.dw` `operation:review_status` 守卫（`completions.rs`、`pdp.rs`） | Cedar Schema v2.1.0（`action "operation:review_status"`） |
| 层级标签、通配回退与角色声明 | 抽象为规范类别标签与固定主体 | `parse_and_validate_resource_tags`、`project_label_classes`、精确优先通配回退、未声明角色告警与 `compile_strict`（`dbox-proto/src/registry.rs`、`layered.rs`） | 注册表与策略一致性及归因检查 |

其余实现细节（路径/主机通配交集、HMAC 验签、时钟过期、策略与注册表一致性及完整 HTTP/MCP 代理集成）由 `grimsel-analyzer`（SymCC + `cvc5`）与 Rust 单元测试、端到端回归测试覆盖。

# 形式化验证（`formal/`）

[English](README.md) | 简体中文

本目录包含 **Grimsel** 多跳委托与跨 Agent 信息流控制（IFC）状态机的 TLA+ 形式化规范及 TLC 有限模型检查配置：

- `DboxDelegIfc.tla`：状态机规范、核心安全不变式与非空洞可达性证人断言。
- `DboxDelegIfc.cfg`：TLC 主检查配置。
- `DboxDelegIfc_Sensitivity.cfg`：参数敏感性扩展配置。

## 验证的核心安全性质

模型在正常执行、崩溃重启、保留期日志裁剪与策略热更新场景下检验五条核心安全性质：

| 性质 | 不变式 | 验证目标 |
|---|---|---|
| T1 委托只能衰减 | `InvT1_DelegationAttenuation` | 委托放行的动作始终落在委托链作用域与全部上游主体权限的交集内 |
| T2 防截断绕过 | `InvT2_NoTruncation` | `ambient=false` 主体与持有活跃义务的主体无法通过直连路径绕过约束 |
| T3 污点单调传播 | `InvT3_TaintMonotonicity` | 机密性与完整性标签沿数据流单调增长，且在重启与日志裁剪后不丢失 |
| T4 强健脱敏与背书 | `InvT4_RobustDeclassification` | 仅允许无完整性缺陷、不在对象溯源链中的非 ambient 降级者执行降级或背书 |
| T5 汇点非干扰 | `InvT5_SinkNoninterference` | 通过锁步自组合验证机密数据不会泄漏到低权限汇点 |

另配有 `TypeOK` 与 `InvLockstep` 辅助不变式检验状态良构性与双迹一致性，并通过 `DboxDelegIfc.tla` 底部的取反证人断言证实全部关键路径真实可达、非空洞成立。

## 使用 TLC 复现

需要 Java 11+ 与来自 [TLA+ Releases](https://github.com/tlaplus/tlaplus/releases) 的 `tla2tools.jar`，在 `formal/` 目录下执行：

```bash
# 1. 语法与语义检查（SANY）
java -cp tla2tools.jar tla2sany.SANY DboxDelegIfc.tla

# 2. 主配置有限模型穷举检查
java -XX:+UseParallelGC -Xmx4g -cp tla2tools.jar tlc2.TLC \
    -config DboxDelegIfc.cfg -workers auto -deadlock -cleanup DboxDelegIfc.tla
```

主配置实测记录（TLC2、Java 17、8 线程）：**生成 1,293,784 个状态 / 178,802 个去重状态**，完整搜索深度 6（队列清零，耗时 1 分 09 秒），7 条不变式**零反例**；将视图切换为 `VIEW WitnessView` 并逐条检验取反断言后，**11/11** 条可达性证人全部证实可达。

## 建模边界与实现互补

TLA+ 模型在标准密码学不可伪造假设与已建模传播边前提下验证有界顺序状态机语义；路径/主机通配交集、HMAC 验签、时钟过期、持久化故障注入及完整 HTTP/MCP 代理集成等实现层细节由 Rust 单元测试与端到端回归测试（`cargo +1.98.1 test --workspace`）覆盖。

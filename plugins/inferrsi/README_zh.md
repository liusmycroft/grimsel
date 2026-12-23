# Grimsel — InferRSI 安全网关插件

[English](README.md) | 简体中文

`grimsel-inferrsi` 是面向 InferRSI 递归自优化流程的零外部依赖 Python 3.10+ 适配包与 Dogwood 1.2.0 分层策略包。它完全基于 `dbox-server` 公开 HTTP API 与 `strands-box` 配置契约工作，无需修改 Grimsel 核心引擎，即可提供四类职责、五个角色的权限隔离、跨 Agent 信息流控制（IFC）、内容哈希绑定背书与 fail-closed 推广门禁。

## 安全模型与角色划分

全局注册表（[`templates/registry.toml`](templates/registry.toml)）采用扁平非传递角色图，覆盖执行、评测、推广与脱敏四类职责、五个角色，权限互不继承：

| 角色 | 默认主体 | 权限范围 | 核心防线 |
|---|---|---|---|
| `evolver` | `rsi-evolver`、`rsi-evolver-*` | 读写目标仓库与候选区、读取知识库与工作区私有配置、受控构建测试命令、批准的模型 API 域名 | 可读取知识库，禁止写入和删除；禁止读写删改冻结 Harness（`res:rsi-harness-frozen`）、宿主机凭据与 Delivery；禁止自评自批；沾染机密污点后全面阻断外发 |
| `sub-evolver` | `rsi-sub-evolver`、`rsi-sub-*` | 与 `evolver` 相同的工作区基线范围 | 强制 `require_delegation = true`，必须携带有效 `Delegation Permit`，受作用域交集与委托深度 `<= 3` 限制 |
| `harness-evaluator` | `rsi-evaluator` | 仅直接角色可读目标仓库、候选区、冻结 Harness 与知识库；可执行 `operation:review_status` 与 `untrusted:rsi` 类的 `taint:endorse` | 内核保证不改变机密标签（`C_after == C_before`），并校验 `provenance_clean`（`requester != approver`） |
| `promoter` | `rsi-promoter` | 读取已放行候选并写入 Delivery 与知识库 | 硬性 `forbid` 门禁：候选对象或载荷携带任何未清除的 `res_integ` 或 `res_conf` 一律拒收 |
| `rsi-redactor` | `rsi-redactor` | 仅直接角色审查候选文件、`operation:review_status` 及 `secret:rsi` / `secret:env` 类的 `taint:declassify` | 强制 `provenance_clean`，仅允许将允许类别清零 |

## 快速开始

安装插件包，使用 `grimsel rsi init` 初始化工作区策略包与角色密钥，并加载生成的 `0600` 环境文件：

```bash
pip install ./plugins/inferrsi

grimsel rsi init --workspace rsi-prod
source ~/.grimsel/rsi/rsi-prod/rsi.env
```

`rsi.env` 会导出 `GRIMSEL_URL`、`GRIMSEL_PDP_URL`、`GRIMSEL_WORKSPACE_ID`、`GRIMSEL_GROUP_ID`、五个作用域受限的角色密钥（`GRIMSEL_EVOLVER_KEY`、`GRIMSEL_SUB_EVOLVER_KEY`、`GRIMSEL_EVALUATOR_KEY`、`GRIMSEL_PROMOTER_KEY`、`GRIMSEL_REDACTOR_KEY`）、`GRIMSEL_INFERRSI_TEMPLATE_DIR` 以及 InferRSI 插件入口变量。若使用自定义运行时目录，也可通过 `GRIMSEL_RSI_TARGET_DIR`、`GRIMSEL_RSI_KNOWLEDGE_DIR` 与 `GRIMSEL_RSI_CANDIDATES_DIR` 指定。

管理员密钥（`GRIMSEL_ADMIN_KEY`）不会写入 `rsi.env`，仅在执行 `on_session_end` 等管理操作时单独提供。

## 两种接入方式

### 1. 隔离执行后端（`inferrsi.confinement_backends`）

包内声明标准 Python entry point：

```toml
[project.entry-points."inferrsi.confinement_backends"]
grimsel-box = "grimsel_inferrsi.backend:GrimselBoxBackend"
```

`GrimselBoxBackend` 与 `grimsel-inferrsi-run` CLI 负责：

- 基于 [`templates/box.rsi.toml`](templates/box.rsi.toml) 在工作区与 `box_dir` 外侧原子生成 `0600` 权限的运行时 TOML 配置，并动态解析命令对应的真实非符号链接可执行文件路径写入 `[agent.filesystem].exec`。
- 将完整工作负载命令一次性写入 `[agent].command`，不再在 `strands-box` 命令行末尾重复传递参数。
- 完整兼容 `rsi.env`：显式 CLI 参数优先，其次读取 `GRIMSEL_WORKSPACE_ID` / `GRIMSEL_GROUP_ID`、`GRIMSEL_URL` / `GRIMSEL_PDP_URL`、`GRIMSEL_RSI_*_DIR` 以及按角色匹配的作用域密钥（`evolver` 使用 `GRIMSEL_EVOLVER_KEY`，`sub-evolver` 使用 `GRIMSEL_SUB_EVOLVER_KEY`）。
- 过滤所有密钥类环境变量（`OPENAI_API_KEY`、`ANTHROPIC_API_KEY`、`GRIMSEL_*_KEY`、`DBOX_*_TOKEN` 及所有角色与管理员密钥），禁止其进入 `[agent.env]`，同时在 `strands-box` 子进程环境中剥离管理员及其他角色密钥，仅在 `[egress.*]` 出口边界通过幻影令牌注入模型凭据。
- 仅当未提供显式作用域令牌（`GRIMSEL_SCOPED_TOKEN`）且未命中对应角色密钥时，才在存在 `GRIMSEL_ADMIN_KEY` 的前提下自动签发临时 Agent Key 并在退出时吊销。
- 以 `sub-evolver` 角色启动时若缺少 `Delegation Permit`，直接 fail-closed 拒绝启动。

CLI 示例（已执行 `source ~/.grimsel/rsi/rsi-prod/rsi.env`）：

```bash
export OPENAI_API_KEY="<provider-api-key>"

# 自动读取 rsi.env 中的 GRIMSEL_WORKSPACE_ID（rsi-prod）与 GRIMSEL_EVOLVER_KEY
grimsel-inferrsi-run \
  --role evolver \
  --workspace /workspace \
  --task-id rsi-session-01 \
  -- python3 optimize_kernel.py
```

委托子会话示例（自动读取 `rsi.env` 中的 `GRIMSEL_SUB_EVOLVER_KEY` 并校验 Delegation Permit）：

```bash
grimsel-inferrsi-run \
  --role sub-evolver \
  --workspace /workspace \
  --task-id rsi-session-01 \
  --delegation-permit "$GRIMSEL_DELEGATION_TOKEN" \
  -- python3 tune_tile.py
```

### 2. 生命周期钩子（`grimsel-inferrsi-hook`）

`grimsel-inferrsi-hook` 从 stdin（或 `--input <file>`）读取 JSON 载荷，向 stdout 输出结构化 JSON，并按确定性退出码 fail-closed 返回：

| 退出码 | 含义 |
|---|---|
| `0` | 允许放行或阶段正常完成 |
| `2` | 策略拒绝、TOCTOU 哈希不一致、符号链接逃逸或背书/推广被拒 |
| `3` | JSON 输入错误、缺少必填字段或缺少密钥环境变量 |
| `4` | `dbox-server` 不可达、超时、处于 poisoned 状态或返回 5xx（fail-closed） |

宿主机到沙箱的路径映射规则：当 JSON 载荷提供 `workspace_root` 时，钩子会校验 `artifact_path` 严格位于 `workspace_root` 内且不含符号链接穿越，再将其相对路径映射到 `sandbox_root`（默认 `/workspace`）之下；若已显式提供 `sandbox_path`，则优先使用显式值。

支持的五大生命周期阶段：

- `after_start`：校验 `GET /v1/health`（`status == "ok"` 且非 poisoned）并记录当前 `model_hash`。
- `after_round`：通过 `O_NOFOLLOW` 安全读取并计算候选文件实时 SHA-256，可选拉取本轮 `GET /v1/audit/decisions` 摘要。
- `after_final_retest`：`verdict != "PASS"` 时拒绝盖章并返回 `endorsed: false`；`verdict == "PASS"` 时实时重算磁盘文件 SHA-256 并比对入参哈希，持 `GRIMSEL_EVALUATOR_KEY` 调用 `POST /v1/taint/endorse` 摘除 `untrusted:rsi:candidate`。
- `before_promote`：实时重算磁盘文件 SHA-256 与 inode 元数据（防复测后掉包 TOCTOU 与符号链接逃逸），持 `GRIMSEL_PROMOTER_KEY` 依次向 `POST /v1/decide` 校验候选 `fs:read` 与目标 `promote_target_path` 的 `fs:write`，任一拒绝立即以退出码 `2` 阻断落盘。
- `on_session_end`：关闭任务（`POST /v1/task/{task_id}/close`）并逐一吊销本轮临时密钥（`POST /v1/keys/{key_id}/revoke`）。该阶段需要单独提供管理员凭据 `GRIMSEL_ADMIN_KEY`（或 `DBOX_ADMIN_TOKEN`），不包含在 `rsi.env` 中。

钩子调用示例（已执行 `source ~/.grimsel/rsi/rsi-prod/rsi.env`）：

```bash
# 独立复测通过后签发内容哈希绑定背书（使用 rsi.env 中的 GRIMSEL_EVALUATOR_KEY）
printf '%s\n' '{
  "phase": "after_final_retest",
  "workspace_id": "rsi-prod",
  "verdict": "PASS",
  "artifact_path": "/workspace/candidates/patch.diff",
  "workspace_root": "/workspace",
  "requester": "rsi-evolver"
}' | grimsel-inferrsi-hook

# 推广写入 Delivery 或知识库前执行门禁校验（使用 rsi.env 中的 GRIMSEL_PROMOTER_KEY）
printf '%s\n' '{
  "phase": "before_promote",
  "workspace_id": "rsi-prod",
  "artifact_path": "/workspace/candidates/patch.diff",
  "workspace_root": "/workspace",
  "promote_target_path": "/workspace/delivery/patch.diff"
}' | grimsel-inferrsi-hook

# 会话结束时关闭任务并吊销临时密钥（需单独传入 GRIMSEL_ADMIN_KEY）
printf '%s\n' '{
  "phase": "on_session_end",
  "workspace_id": "rsi-prod",
  "task_id": "rsi-session-01",
  "key_ids": ["key-ephemeral-1"]
}' | GRIMSEL_ADMIN_KEY="$GRIMSEL_ADMIN_KEY" grimsel-inferrsi-hook
```

## 策略包模板单源路径

`templates/` 下的策略与配置模板是唯一源目录，同时打包进发布的 wheel，供本插件和 CLI 工具共同引用：

- `templates/registry.toml`（全局注册表）
- `templates/policies/00-rsi-guardrails.dw`
- `templates/policies/10-role-evolver.dw`
- `templates/policies/11-role-evaluator.dw`
- `templates/policies/12-role-promoter.dw`
- `templates/box.rsi.toml`

## 攻防验证与形式化检查

1. 在仓库根目录编译 `dbox-server`：

```bash
cargo build -p dbox-server
```

2. 在子 Shell 中运行完整 Python 测试集（共 26 项：16 项单元测试与 10 项端到端测试，包含 `test_e2e_attacks.py` 中面向真实 `dbox-server` 的 7 项攻防及临时密钥生命周期测试，以及 `test_real_box_e2e.py` 中面向真实 `strands-box` 执行与独立 wheel 打包的 3 项测试）：

```bash
(cd plugins/inferrsi && pytest -v)
```

3. 在仓库根目录运行 `grimsel-analyzer` 静态缺陷检测与 `grimsel-standard` 四维数据边界验证：

```bash
cat plugins/inferrsi/templates/policies/00-rsi-guardrails.dw \
    plugins/inferrsi/templates/policies/10-role-evolver.dw \
    plugins/inferrsi/templates/policies/11-role-evaluator.dw \
    plugins/inferrsi/templates/policies/12-role-promoter.dw > /tmp/rsi-policy.dw

grimsel-analyzer validate --grimsel-schema \
  --registry plugins/inferrsi/templates/registry.toml \
  --policy /tmp/rsi-policy.dw

grimsel-analyzer perimeter --grimsel-schema --preset grimsel-standard \
  --registry plugins/inferrsi/templates/registry.toml \
  --policy /tmp/rsi-policy.dw
```

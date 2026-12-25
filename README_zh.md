# Grimsel

[![Website](https://img.shields.io/badge/Website-grimselstack.com-2563eb.svg)](https://grimselstack.com)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

[English](README.md) | 简体中文 | [项目官网 (grimselstack.com)](https://grimselstack.com)

**Grimsel** 是面向 AI Agent 的集中式授权控制面与运行时治理平台，负责在多 Agent、多进程与跨主机环境中统一执行访问策略、多跳委托边界、跨 Agent 信息流控制、受控脱敏放行、共享出口预算与实时审计。

Grimsel 安全体系由三个协同项目组成：

- **[Grimsel](https://github.com/liusmycroft/grimsel)**（本仓库）：集中式策略决策点（`dbox-server`）、只读自动审核守护进程（`dbox-redactor`）、Web 控制台、宿主平台插件（OpenHands 与 Paseo）以及统一命令行工具 `grimsel`。
- **[Grimsel Analyzer](https://github.com/liusmycroft/grimsel-analyzer)**：面向时序 Cedar 策略与统一安全模型包的部署前静态验证引擎，在策略上线前发现扩权路径与信息流边界缺陷。
- **[Grimsel Box](https://github.com/liusmycroft/grimsel-box)**：操作系统级沙箱运行时，隔离 Agent 执行环境并按 fail-closed 方式执行 Grimsel 裁决。

项目概览与架构介绍见 [Grimsel 官网（grimselstack.com）](https://grimselstack.com)。

## 系统架构

![Grimsel 系统架构](docs/assets/architecture-zh.svg)

### 安全模型三层解耦

在安全模型设计上，Grimsel 按“规则裁决、运行期记账、基础事实”划分为三层，并把策略文件与注册配置统一编译为带唯一哈希（`model_hash`）的不可变安全模型包，保证线上执行与上线前静态验证面对的是同一份模型：

1. **策略裁决层（`deploy/dbox-server/policies/*.dw`）**：基于官方 **Dogwood**（`=1.2.0`）时序 Cedar 语言编写分层策略，按全局安全护栏、角色能力模板、工作区边界、关键资源保护四层依次求值。外发拦截与脱敏放行规则全部显式写在 `.dw` 文件里，直接读取白盒上下文（`conf_classes`、`integ_classes`、`payload_conf_classes`、`payload_integ_classes`、`res_tags`、`transition.*`），不依赖隐藏开关；生产与一键部署统一加载 `deploy/dbox-server/policies/` 目录（`examples/standalone-policy.dw` 仅作单文件示例与测试参考）。
2. **运行时内核层（`dbox-server`）**：服务端权威状态转移内核，以 fail-closed 方式实时处理每次操作请求并维护全局状态，涵盖机密性与完整性双维污点追踪（单调累加传播）、多跳委托链衰减校验、出口流量与低带宽枚举通道比特预算扣减、文件完成事件流水、一次性放行审批验签以及实时决策审计流，向上为 Web 控制台、`grimsel` CLI 与可选的只读自动审核守护进程 `dbox-redactor` 提供接口。
3. **全局注册层（`registry.toml`）**：只负责声明系统里的客观事实，不包含任何授权逻辑。配置精简为两类核心声明：`[[agents]]`（辅以可选 `[roles]` 角色继承图）登记 Agent 身份、通配符兜底规则、工作区归属、对端通信地址与委托要求；`[[resources]]` 用统一前缀匹配器（`fs:`、`net:`、`http:`、`mcp:`、`channel:`）为文件、域名、服务与通信通道打上命名空间标签（`secret:*`、`meta:*`、`untrusted:*`、`res:*`），并标明共享外部存储（`shared = true`）或枚举通道规格（`enum_values`、`max_bits`）。底层由 `dbox-proto`（Schema v2.1.0）、四类凭证体系、服务端 CAS 乐观锁与 `redb` 嵌入式事务存储支撑多代快照与原子回滚。

### 全局注册表与白盒策略示例

```toml
# deploy/dbox-server/registry.toml
[roles]
coder = ["reviewer"]

[[agents]]
id = "agent-coder-1"
roles = ["coder"]

[[resources]]
id = "env-secrets"
match = ["fs:/**/.env", "fs:/**/.env.*", "fs:~/**/.env", "fs:~/**/.env.*"]
tags = ["secret:env:prod"]

[[resources]]
id = "vault"
match = ["http:vault.internal/**", "net:vault.internal"]
tags = ["res:vault"]
```

```cedar
// deploy/dbox-server/policies/00-global-guardrails.dw
@id("global_ifc_conf_egress_guard")
forbid (principal, action in [Box::Action::"http:request", Box::Action::"mcp:call"], resource)
when {
    context has dbox &&
    !context.dbox.payload_conf_classes.isEmpty()
}
unless {
    context.dbox has res_tags &&
    context.dbox.res_tags.contains("res:vault") &&
    ["secret:env"].containsAll(context.dbox.payload_conf_classes) &&
    context.dbox.payload_integ_classes.isEmpty()
};
```

### 标签类两段投影、`meta:*` 与完整性污点恢复

- **两段式标签类投影**：`registry.toml` 中声明的具体机密性与完整性标签在注入 `.dw` 策略上下文（`conf_classes`、`integ_classes`、`payload_conf_classes`、`payload_integ_classes`）时，会自动投影为以 `:` 分隔的前两段类别。例如 `secret:env:prod` 投影为 `secret:env`，`untrusted:mcp:issues` 投影为 `untrusted:mcp`。
- **`meta:*` 标签语义**：当资源声明了 `meta:*` 标签时，元数据读取（`fs:stat`、`fs:exists`、`fs:list_dir`）与内容读取（`fs:read`）均会按两段式投影产生机密性污点（写入 `conf_classes`，例如 `meta:existence`）。若仅需不触发污点传播的资源结构标注，请使用 `res:*` 标签（暴露于 `context.dbox.res_tags`）。
- **完整性污点恢复**：针对特定内容哈希对象，可通过 `POST /v1/taint/endorse`（或 `grimsel approval redeem --action taint:endorse`）进行背书放行；若需为后续工作重置主体累积污点，可通过推进上下文纪元（`POST /v1/agent/{id}/epoch`）或关闭任务（`POST /v1/task/{id}/close`）恢复干净状态。

## 三组件协作流程

![Grimsel 三组件协作流程](docs/assets/collaboration-zh.svg)

Grimsel 生态的三个仓库分别承担“静态验证、集中裁决、沙箱执行”三段职责，通过上线前和运行期两条闭环协同工作：

- **上线前验证闭环（`Grimsel ↔ Grimsel Analyzer`）**：运维或开发者在 Web 控制台或 `grimsel` CLI 中调整全局注册表与 `.dw` 策略后，Grimsel 编译生成带唯一哈希（`model_hash`）的安全模型包。**Grimsel Analyzer** 持 `Admin Key` 从 `GET /v1/verification/bundle` 拉取完整模型包，调用 `cvc5` 按 Partitioned 时序模式完成语法校验、权限增量对比（No-New-Access）与四维安全边界证明，输出门禁结论与反例轨迹，把存在越权或数据泄露风险的规则拦在上线之前。
- **运行时执行与放行闭环（`Grimsel ↔ Grimsel Box`）**：受管 AI Agent 运行在 **Grimsel Box** 提供的操作系统级隔离沙箱内，所有文件、Shell、网络、HTTP 与 MCP 调用均由本地执行节点（`dbox-node`）拦截，携带按角色与工作区限权的 `Agent Key` 与可选委托凭证请求 `POST /v1/decide`；沙箱严格按 fail-closed 方式执行裁决，并在动作完成后通过 `POST /v1/record` 上报结果与文件 SHA-256 摘要，实时驱动控制面的污点记账、审计流与文件完成流水。需要对外交接文件时，可选的只读守护进程 `dbox-redactor` 以 `:ro` 权限扫描出站目录，通过规则后调用 `POST /v1/taint/declassify` 自动放行，未通过则标记为 `Rejected` 转交人工签发一次性放行审批。

## 凭证体系

Grimsel 采用两层四类凭证模型，无需额外维护独立的节点密钥：

| 层次 | 凭证类型 | 环境变量 / 接口 | 用途 |
|---|---|---|---|
| 控制面 | **Admin Key**（`<GRIMSEL_ADMIN_KEY>`） | `GRIMSEL_ADMIN_KEY` | 运维人员、Web 控制台、Analyzer 与 `grimsel` CLI 管理注册表、策略、密钥与放行审批 |
| 数据面 | **Agent Key**（`<GRIMSEL_AGENT_KEY>`） | `GRIMSEL_AGENT_KEY`、`POST /v1/keys` | 按 Agent、工作区与角色限权的运行时密钥，供沙箱、`dbox-node` 与 `dbox-redactor` 使用 |
| 数据面 | **Delegation Permit** | 由 `GRIMSEL_DELEGATION_KEY`（`DBOX_DELEGATION_KEY`）签发 | 跨 Agent 多跳协作交接时携带的加密衰减能力凭证，绑定发起者、跳数与收窄后的任务范围 |
| 数据面 | **Release Approval** | `POST /v1/approvals`（由 `GRIMSEL_APPROVAL_KEY` 或 `GRIMSEL_DELEGATION_KEY` 签发） | 绑定目标对象内容 SHA-256 摘要与对象版本号的一次性审批凭证，用于受控脱敏或背书放行 |

## 安装

### 方式一：安装 `grimsel` CLI（推荐）

通过 [deploy/install.sh](deploy/install.sh) 安装预编译 CLI 二进制：

```bash
curl -fsSL https://raw.githubusercontent.com/liusmycroft/grimsel/master/deploy/install.sh | sh
```

也可在安装完成后直接引导接入 OpenHands 或 Paseo：

```bash
curl -fsSL https://raw.githubusercontent.com/liusmycroft/grimsel/master/deploy/install.sh | sh -s -- openhands
curl -fsSL https://raw.githubusercontent.com/liusmycroft/grimsel/master/deploy/install.sh | sh -s -- paseo
```

各平台完整发布包（`grimsel-bundle-<platform>.tar.gz`）同时包含预编译的 `grimsel`、`dbox-server`、`dbox-node`、`dbox-redactor` 二进制文件以及 `registry.toml`、`policies/*.dw`、`redactor.example.toml` 模板配置。

### 方式二：从源码编译

编译 Rust 工作区需要 Rust 2024 edition（`1.98.1`）以及同级目录下的 `grimsel-box`；使用 Docker Compose 构建完整含静态分析服务的环境时，还需同级目录 `grimsel-analyzer`：

```text
<workspace>/
├── grimsel/            # 本仓库
├── grimsel-box/        # 编译 Rust 工作区必需的同级仓库
└── grimsel-analyzer/   # 可选同级仓库（Docker Compose 启动 analyzer-service 时必需）
```

```bash
git clone https://github.com/liusmycroft/grimsel.git
git clone https://github.com/liusmycroft/grimsel-box.git
cd grimsel
cargo +1.98.1 build --release -p dbox-cli --bin grimsel
```

## 快速上手

### 1. 一键接入 OpenHands 与 Paseo

| 场景 | 命令 | 后续步骤 |
|---|---|---|
| 启动全新 OpenHands 栈 | `grimsel openhands` | 打开界面并选择 `Claude Code · Grimsel`、`Codex · Grimsel` 或 `OpenCode · Grimsel` 发起会话 |
| 接入已有 OpenHands 实例 | `grimsel openhands attach` | 在新会话中选择 `· Grimsel` 受管 Agent（支持 `--url`、`--in-place` 与 `--kubernetes`） |
| 接入 Paseo | `grimsel paseo` | 在 Paseo 的 Provider 选择器中选择 `Claude Code · Grimsel`、`Codex · Grimsel` 或 `OpenCode · Grimsel`（接入远程已有控制面时可传 `--grimsel-url <url> --admin-key <key>`） |

常用运维与诊断命令：

```bash
grimsel status               # 查看控制面、OpenHands 与 Paseo 运行状态（支持 --json）
grimsel doctor               # 诊断 Docker、隔离就绪度、端口、运行时清单与 Paseo 状态
grimsel open                 # 打开 Grimsel Web 控制台（加 --no-open 仅打印地址）
grimsel upgrade              # 按清单升级并自动保存回滚快照
grimsel rollback             # 恢复此前升级或 --in-place 切换保存的快照
grimsel openhands detach     # 无损移除 Grimsel 的 OpenHands 集成组件（保留用户数据）
grimsel paseo detach         # 无损移除 Grimsel 的 Paseo 插件、配对文件与运行时包
```

固定版本的容器镜像与发布产物清单见 [deploy/release-manifest.json](deploy/release-manifest.json)。

### 2. 使用 Docker Compose 启动完整控制面

在同级目录备好 `../grimsel-box` 与 `../grimsel-analyzer` 后，通过 [docker-compose.yml](docker-compose.yml) 启动完整栈（`dbox-server`、`analyzer-service`、`web` 与 `gateway`）：

```bash
docker compose --env-file deploy/dev.env.example up --build
```

统一网关默认监听 `http://127.0.0.1:8000`：

- `/` — Grimsel Web 控制台（运行时治理、全局注册表、实时审计与策略静态分析）
- `/api/dbox/*` — 集中式 PDP 接口（`dbox-server`）
- `/api/analyzer/*` — 部署前静态分析接口（`grimsel-analyzer`）

[deploy/dev.env.example](deploy/dev.env.example) 仅用于本地开发；共享或生产环境请配置独立的 `GRIMSEL_ADMIN_KEY` 与 `DBOX_DELEGATION_KEY`，或使用 `grimsel openhands` / `grimsel paseo` 自动在 `~/.grimsel/credentials.env` 生成 `0600` 权限凭证。

### 3. 直接使用 PDP / PEP 与接入 Grimsel Box

使用全局注册表与分层策略目录直接启动 `dbox-server`，签发 Agent Key 并运行受控命令：

```bash
cargo +1.98.1 build --workspace

# 为本地开发导出 Admin Key 与签名密钥
# （未单独设置 GRIMSEL_APPROVAL_KEY 时默认复用 GRIMSEL_DELEGATION_KEY / DBOX_DELEGATION_KEY）
export GRIMSEL_ADMIN_KEY=<GRIMSEL_ADMIN_KEY>
export GRIMSEL_DELEGATION_KEY=k1=local-dev-signing-key-replace-me
mkdir -p "$HOME/proj"

# 使用规范生产策略目录在本地启动 PDP 服务
# （examples/standalone-policy.dw 仅作单文件示例与测试参考）
./target/debug/dbox-server \
  --listen 127.0.0.1:8080 \
  --db ./data/dbox-pdp.redb \
  --registry ./deploy/dbox-server/registry.toml \
  --policy-dir ./deploy/dbox-server/policies

# 签发按角色与工作区限权的 Agent Key（自动读取环境中的 GRIMSEL_ADMIN_KEY）
./target/debug/grimsel key create --agent-id agent-coder-1 --workspace default --role coder --ttl 3600

# 通过 PEP 节点执行受控 Shell 命令
GRIMSEL_AGENT_KEY=<GRIMSEL_AGENT_KEY> \
./target/debug/dbox-node shell \
  --pdp http://127.0.0.1:8080 \
  --agent-id agent-coder-1 \
  --home "$HOME" \
  --bind "$HOME/proj:$HOME/proj" \
  --cmd "echo hello"
```

- **接入 Grimsel Box**：在 `box.toml` 中配置 `[grimsel]` 段（填入 PDP 地址与 `Agent Key`），即可为 OS 级沙箱中的 Agent 启用集中策略与审计治理。
- **联动 Grimsel Analyzer**：在 Web 控制台静态分析面板或通过 `grimsel-analyzer perimeter --grimsel-schema --preset grimsel-standard --registry deploy/dbox-server/registry.toml --policy <policy.dw>` 对 `.dw` 策略与当前安全模型包做上线前验证（需显式传入 `--policy`，并使用 `perimeter` 或 `analyze` 执行预设边界验证，而非 `validate`）。验证 `deploy/dbox-server/policies/` 多文档生产策略包时，请先按文件名排序合并 `.dw` 文件或直接拉取 `GET /v1/verification/bundle`。
- **平台插件文档**：见 [plugins/README_zh.md](plugins/README_zh.md)，包含 [OpenHands 插件](plugins/openhands/README_zh.md) 与 [Paseo 插件](plugins/paseo/README_zh.md) 使用说明。

## 自动审核守护进程（`dbox-redactor`）

Grimsel 内置可选的只读自动审核守护进程 `dbox-redactor`，基于公开 API 自动完成交接文件的安全脱敏核验，全程无需对 Agent 沙箱目录拥有写权限：

- 使用独立限权的 `Agent Key`（如 [deploy/dbox-server/policies/12-role-redactor.dw](deploy/dbox-server/policies/12-role-redactor.dw) 定义的 `env-redactor` 角色）消费 `GET /v1/operations/completions`（持久化断点补齐）与 `GET /v1/operations/completions/stream`（实时 SSE）文件完成流。
- 从只读挂载目录（`:ro`）读取待审核的交接文件（同时支持容器路径如 `/workspace/outbox` 与 `dbox-node` 家目录折叠路径如 `~/proj/outbox`），校验路径安全（防止目录穿越与符号链接逃逸）与内容 SHA-256 摘要，并依次执行内置敏感信息规则（`secrets-default`）、自定义正则规则（`deny` / `allow`）以及可选的隔离外部脚本过滤器（清空环境变量、标准输入流式传参、超时与输出上限控制、异常即 fail-closed）。建议将 `max_file_bytes` 保持在 `dbox-node` 4 MiB（`4,194,304` 字节）哈希上限以内，以确保每个完成写入的文件都带有可校验的 SHA-256 摘要。
- 仅当全部过滤器通过且对象携带的机密类别完全落在 `allowed_conf_classes` 白名单内时，提交绑定对象版本号的 `POST /v1/taint/declassify` 脱敏放行请求；未通过时调用 `PATCH /v1/operations/completions/{id}/status`（需在 `.dw` 策略中显式放行 `Box::Action::"operation:review_status"`）标记为 `Rejected`，交由人工签发 `Release Approval`。

可通过 `grimsel` CLI 或 Docker Compose 可选 Profile 运行：

```bash
# 1. 为审核守护进程签发按角色限权的 Agent Key
export GRIMSEL_REDACTOR_KEY="$(grimsel key create --agent-id redactor --workspace prod-service --role env-redactor --json | jq -r .key)"

# 2. 本地离线测试过滤流水线（无需连接服务端）
grimsel redactor test --config deploy/dbox-server/redactor.example.toml --file ./handoff.md

# 3a. 宿主机本地运行：创建配置与出站目录，复制模板到 ~/.grimsel/config/redactor.toml，
#     并按模板中的宿主机配置段修改可写的 cursor_file（如 ./redactor-cursor.json）、
#     path_mappings（将 sandbox_prefix = "~/proj/outbox" 映射到 "$HOME/proj/outbox"）
#     以及匹配的 include_globs / exclude_globs
mkdir -p ~/.grimsel/config "$HOME/proj/outbox"
cp deploy/dbox-server/redactor.example.toml ~/.grimsel/config/redactor.toml
grimsel redactor status
grimsel redactor start

# 3b. 或通过 Docker Compose 可选 Profile 复用 dbox-server 镜像以只读方式挂载出站目录启动
GRIMSEL_REDACTOR_KEY="$GRIMSEL_REDACTOR_KEY" \
GRIMSEL_REDACTOR_OUTBOX_DIR=/path/to/outbox \
  docker compose --env-file deploy/dev.env.example --profile redactor up --build
```

完成事件流、状态更新、脱敏放行与人工审批接口均为标准公开 HTTP/SSE API，第三方 DLP 扫描器、审批流或自定义核验服务均可直接接入。

## 内置策略包（`grimsel pack`）

Grimsel 在 [packs/](packs/) 目录下内置 6 套参数化策略包，每套策略包统一包含清单（`pack.toml`）、全局注册表（`registry.toml`）、安全边界配置（`perimeter.json`）、分层 Dogwood 策略（`policies/*.dw`）以及可选的 `dbox-redactor` 审核配置（`redactor*.toml`）。

| 策略包 ID | 货架分类 | 成熟度等级 | 适用场景与核心能力 |
|---|---|---|---|
| `starter-dev` | `quickstart` | `L1-starter` | 编码 Agent 基线防护，覆盖凭证防窃取、SSRF 与提权拦截及受控 LLM/依赖源白名单 |
| `cloud-devsecops-genai` | `scenario` | `L2-standard-plus` | 云原生 DevSecOps 与 GenAI/MCP 纵深防御，覆盖破坏性 IaC/CLI 拦截、提示注入隔离与自动审核交接 |
| `finance-mlps3-zero-exfil` | `compliance` | `L3-strict` | 面向等保三级、PCI DSS v4.0 与 RMiT 的零外泄高审计配置，提供非传递职责分离与审计日志 WORM 保护 |
| `saas-privacy-residency` | `compliance` | `L2-standard-plus` | 对齐 SOC 2、ISO/IEC 27001、GDPR 与 PIPL 的跨境数据驻留与 PII 隔离配置，支持双区域审核守护进程 |
| `multi-agent-enterprise` | `workload` | `L3-strict` | 多业务单元隔离与多跳委托治理配置，支持按 BU 隔离机密标签类与受控跨 Agent 通道 |
| `strict-airgap-research` | `workload` | `L3-strict` | 零公网物理隔离研发与自进化流水线配置，支持宿主机挂载隔离约束与哨兵外联冻结 |

通过 `grimsel pack` 子命令完成策略包选型、静态验证、原子部署、导出与回滚卸载：

```bash
# 查看内置策略包列表与元数据、参数、分层策略及预设 Agent Key 清单
grimsel pack list
grimsel pack list --shelf compliance
grimsel pack inspect starter-dev

# 运行 5 问选型向导（或直接指定策略包 ID）生成参数文件 pack-values.toml
grimsel pack init --out ./pack-values.toml

# 渲染策略包并执行 Registry/Redactor 校验及 grimsel-analyzer 五道形式化门禁
grimsel pack verify starter-dev --values ./pack-values.toml

# 验证并通过 POST /v1/bundles/apply 原子提交全局注册表与分层策略，
# 自动签发声明的 Agent Key 至 0600 权限 pack.env（支持 --offline 离线落盘与 --dry-run 预演）
grimsel pack apply starter-dev --values ./pack-values.toml --out ./out/starter-dev

# 导出可独立定制的本地策略包目录
grimsel pack export starter-dev --out ./custom-pack --param workspace_root=/srv/app

# 查看当前已部署策略包状态，或吊销所签发密钥并原子恢复部署前 PDP 基线
grimsel pack status
grimsel pack detach
```

在线部署通过服务端原子整包提交接口 `POST /v1/bundles/apply` 将渲染后的全局注册表与分层 `.dw` 策略文档在单个 `redb` 事务内统一生效（支持 `replace` / `merge` 模式与 `expected_generation` 乐观锁校验），避免多步写入产生中间半生效状态。

## 使用 `grimsel` CLI 管理治理与运维

治理子命令会自动解析 `--url`（依次检查 `--url` / `--server-url` / `--grimsel-url`、`GRIMSEL_SERVER_URL`、`GRIMSEL_PDP_URL`、`DBOX_PDP_URL`、`~/.grimsel/state.json`，默认 `http://127.0.0.1:8080`）与 `--key`（依次检查 `--key`、`GRIMSEL_ADMIN_KEY`、`DBOX_ADMIN_TOKEN` 及 `~/.grimsel/credentials.env`），全部支持 `--json` 输出：

```bash
# 全局注册表（[[agents]]、[[resources]]、[roles]）
grimsel registry get --toml
grimsel registry apply --file deploy/dbox-server/registry.toml --comment "初始化全局注册配置"
grimsel registry agent list
grimsel registry agent set agent-coder-1 --role coder --endpoint coder-1.internal:8443
grimsel registry resource list
grimsel registry resource set prod-migrations --match "fs:/workspace/migrations/**" --tag "res:migrations"
grimsel registry role set coder --parent reviewer --description "代码开发与测试执行角色"
grimsel registry history             # 回滚前查看历史版本号
grimsel registry bundle              # 拉取统一安全模型包（GET /v1/verification/bundle）
grimsel registry rollback --target-generation 1

# 分层策略文档管理
grimsel policy list
grimsel policy validate 10-role-coder --file deploy/dbox-server/policies/10-role-coder.dw --layer role --priority 10 --replay-diff
grimsel policy put 10-role-coder --file deploy/dbox-server/policies/10-role-coder.dw --layer role --priority 10 --role coder
grimsel policy disable 10-role-coder --comment "维护窗口暂停"
grimsel policy enable 10-role-coder
grimsel policy history
grimsel policy rollback --target-generation 1
grimsel policy bundle --verification

# Agent Key、委托凭证（Delegation Permit）与一次性放行审批（Release Approval）
grimsel key list
grimsel key create --agent-id agent-coder-1 --workspace prod-service --role coder --ttl 3600
grimsel key revoke <key-id>
grimsel delegate issue --task-id task-42 --origin paseo-grimsel-orch --to-agent agent-coder-1 --to-workspace prod-service --scope "fs:read:path=/workspace/**" --scope "fs:write:path=/workspace/outbox/**" --ttl 600
# 合法 --object-id 前缀：inode:<dev>:<ino>:<gen>、path:<canonical-path>、msg:<id>、ext:<id>、mount:<id>
grimsel approval issue \
  --object-id path:/workspace/outbox/report.md \
  --content-sha256 <64-hex-sha256> \
  --workspace prod-service \
  --ttl 300
grimsel approval redeem \
  --approval <signed-release-approval> \
  --object-id path:/workspace/outbox/report.md \
  --content-sha256 <64-hex-sha256> \
  --workspace prod-service \
  --requester agent-coder-1 \
  --from-conf secret:env:prod \
  --reason "人工审批放行"

# 文件完成流水与因果决策追踪
grimsel operation completions --workspace prod-service --status Ready
grimsel operation set-status 42 --status Rejected --reason "需要安全复核"
grimsel operation trace <request-id>
```

### 控制面 REST 接口

管理接口需携带 `Admin Key` Bearer 凭证，运行时数据面与完成流接口使用对应的 `Agent Key`：

| 模块 | 接口列表 |
|---|---|
| 健康、指标与 Schema | `GET /v1/health`、`GET /v1/metrics`、`GET /v1/schema`、`GET /v1/verification/bundle` |
| 全局注册表 | `GET/PUT /v1/registry`、`GET/POST /v1/registry/agents`（v1 `GET` 直接返回 JSON 数组 `AgentEntry[]`）、`PUT/DELETE /v1/registry/agents/{id}`、`GET/POST /v1/registry/resources`（v1 `GET` 直接返回 JSON 数组 `ResourceEntry[]`）、`PUT/DELETE /v1/registry/resources/{id}`、`GET /v1/registry/roles`、`PUT/DELETE /v1/registry/roles/{id}`、`POST /v1/registry/rollback` |
| 策略文档与历史 | `GET/PUT /v1/policies`、`POST /v1/policies/validate`、`GET /v1/policies/history`、`GET /v1/policies/history/{generation}`、`POST /v1/policies/rollback`、`GET /v1/policies/documents`、`GET/PUT/DELETE /v1/policies/documents/{doc_id}`、`PATCH /v1/policies/documents/{doc_id}/enabled`、`POST /v1/policies/documents/validate` |
| 策略整包原子提交 | `POST /v1/bundles/apply`（按 `replace` / `merge` 模式与 `expected_generation` 乐观锁原子提交注册表与分层策略文档） |
| 角色与资源分组 | `GET /v1/roles`、`PUT/DELETE /v1/roles/{role_id}`、`GET/PUT /v1/agents/{agent_id}/roles`、`GET /v1/resources/groups`、`GET/PUT/DELETE /v1/resources/groups/{group_id}` |
| 密钥、委托与放行审批 | `GET/POST /v1/keys`、`DELETE /v1/keys/{key_id}`、`POST /v1/keys/{key_id}/revoke`、`GET/POST /v1/tokens`、`DELETE /v1/tokens/{token_id}`、`POST /v1/tokens/{token_id}/revoke`、`POST /v1/delegate/root`、`POST /v1/approvals`、`POST /v1/taint/approval` |
| 数据面、完成流水与审计 | `POST /v1/decide`、`POST /v1/record`、`POST /v1/agents/heartbeat`、`GET /v1/events`、`GET /v1/operations/completions`、`GET /v1/operations/completions/stream`、`PATCH /v1/operations/completions/{id}/status`、`GET /v1/operations/{request_id}`、`GET /v1/audit/decisions`、`GET /v1/audit/stream` |
| 运行时控制与污点 | `GET /v1/agents`、`GET /v1/groups`、`GET /v1/taint/state`、`POST /v1/taint/declassify`、`POST /v1/taint/endorse`、`POST /v1/agent/{id}/epoch`、`POST /v1/task/{task_id}/close`、`POST/DELETE /v1/agent/{id}/quarantine`、`POST /v1/agent/{id}/risk/reset` |

## 运行测试与验证

```bash
# 运行 Rust 工作区全部单元测试与端到端回归测试
cargo +1.98.1 test --workspace

# 运行 Web 控制台与宿主插件测试
(cd web && npm test)
(cd plugins/openhands && npm test)
(cd plugins/paseo && npm test)
```

基准测试复现与形式化模型验证说明见 [bench/README_zh.md](bench/README_zh.md) 与 [formal/README_zh.md](formal/README_zh.md)。

## 生态项目、上游致谢与协议

- **Grimsel 生态**：[Grimsel](https://github.com/liusmycroft/grimsel) · [Grimsel Analyzer](https://github.com/liusmycroft/grimsel-analyzer) · [Grimsel Box](https://github.com/liusmycroft/grimsel-box) · [grimselstack.com](https://grimselstack.com)
- **上游致谢**：Grimsel 基于官方上游 **[Dogwood](https://github.com/dogwood-policy/dogwood)**（`=1.2.0`）时序 Cedar 策略语言与求值库构建，并复用了源自 **[Strands Box](https://github.com/strands-agents/box)** 的沙箱 Shell 与出网网关底层组件。
- **开源协议**：基于 [Apache License 2.0](LICENSE) 发布，上游版权与归属声明保留在 [NOTICE](NOTICE)。

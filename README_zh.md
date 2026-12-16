# Grimsel

[English](README.md) | 简体中文

**Grimsel** 是面向 AI Agent 的集中式授权控制面与运行时治理平台，负责在多 Agent、多进程与跨主机环境中统一执行访问策略、多跳委托边界、跨 Agent 信息流控制、共享出口预算与实时审计。

Grimsel 安全体系由三个协同项目组成：

- **[Grimsel](https://github.com/liusmycroft/grimsel)**（本仓库）：集中式策略决策点（PDP）、Web 控制台、宿主平台插件（OpenHands 与 Paseo）以及统一生命周期命令行工具 `grimsel`。
- **[Grimsel Analyzer](https://github.com/liusmycroft/grimsel-analyzer)**：面向时序 Cedar 策略的部署前静态验证引擎，在策略上线前发现扩权路径与边界缺陷。
- **[Grimsel Box](https://github.com/liusmycroft/grimsel-box)**：操作系统级沙箱运行时，隔离 Agent 执行环境并按 fail-closed 方式执行 Grimsel 裁决。

项目主页与文档：[https://grimsel.dev](https://grimsel.dev)

## 核心原理

```mermaid
flowchart LR
    Analyzer["Grimsel Analyzer<br/>部署前静态验证"] -.->|"验证后的 .dw 策略"| PDP
    Console["Web 控制台与 grimsel CLI"] -->|"策略热更新与审计"| PDP
    subgraph Control["Grimsel 控制面"]
        PDP["集中式 PDP<br/>Dogwood 1.2.0 + 委托验证 + IFC"]
    end
    BoxA["Agent A<br/>Grimsel Box / PEP 节点"] -->|"鉴权与事件上报"| PDP
    BoxB["Agent B<br/>Grimsel Box / PEP 节点"] -->|"鉴权与事件上报"| PDP
```

- **集中式策略决策点（PDP）与分布式执行点（PEP）**：Agent 运行在强隔离的 `grimsel-box` 沙箱或轻量级 `dbox-node` 代理中。每次受控的 Shell、文件、网络出口与 MCP 调用在执行前均向集中式 PDP 请求裁决，PDP 拒绝或不可达时一律按 fail-closed 阻断。
- **基于官方 Dogwood（`=1.2.0`）的时序策略评估**：采用上游官方 Dogwood 时序 Cedar 策略语言（`.dw`），支持同组跨 Agent 风险联动、共享出口字节预算与运行期策略热更新，无需重启正在运行的 Agent。
- **多跳委托链验证**：Agent 之间协作交接时携带加密衰减的委托令牌，下游 Agent 只能收窄权限范围，无法扩权或丢弃上游约束。
- **跨 Agent 信息流控制（IFC）与实时审计**：机密性与完整性标签随 Agent 消息、共享文件、HTTP 出口与 MCP 调用传播，拦截敏感数据外泄与不可信破坏性操作，并将决策与告警实时推送至 Web 控制台。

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
| 接入 Paseo | `grimsel paseo` | 在 Paseo 的 Provider 选择器中选择 `Claude Code · Grimsel`、`Codex · Grimsel` 或 `OpenCode · Grimsel` |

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

- `/` — Grimsel Web 控制台（运行时治理审计 + 策略静态分析）
- `/api/dbox/*` — 集中式 PDP 接口（`dbox-server`）
- `/api/analyzer/*` — 部署前静态分析接口（`grimsel-analyzer`）

[deploy/dev.env.example](deploy/dev.env.example) 仅用于本机回环开发；共享或生产环境请配置独立的 `DBOX_ADMIN_TOKEN` 与 `DBOX_DELEGATION_KEY`，或使用 `grimsel openhands` / `grimsel paseo` 自动在 `~/.grimsel/credentials.env` 生成 `0600` 权限凭证。

### 3. 直接使用 PDP / PEP 与接入 Grimsel Box

本地直接启动 PDP 并体验受控执行与策略热更新：

```bash
cargo +1.98.1 build --workspace

# 启动本机回环 PDP 服务
./target/debug/dbox-server \
  --listen 127.0.0.1:8080 \
  --db ./data/dbox-pdp.redb \
  --policy ./examples/cross_agent_risk.dw

# 通过 PEP 节点执行受控 Shell 命令
./target/debug/dbox-node shell \
  --pdp http://127.0.0.1:8080 \
  --agent-id agent-a \
  --home "$HOME" \
  --bind "$HOME/proj:$HOME/proj" \
  --cmd "echo hello"

# 策略热更新与审计事件查询
./target/debug/dbox-node policy push --pdp http://127.0.0.1:8080 --file ./examples/delegation_and_ifc.dw
./target/debug/dbox-node events --pdp http://127.0.0.1:8080 --limit 20
```

也可以直接运行一键端到端演示脚本：`bash examples/demo.sh`。

- **接入 Grimsel Box**：在 `box.toml` 中配置 `[grimsel]` 段（填入 PDP 地址与受限令牌），即可为 OS 级沙箱中的 Agent 启用集中策略与审计治理。
- **联动 Grimsel Analyzer**：在 Web 控制台静态分析面板或通过 `grimsel-analyzer` CLI 对 `.dw` 策略做上线前验证。
- **平台插件文档**：见 [plugins/README_zh.md](plugins/README_zh.md)，包含 [OpenHands 插件](plugins/openhands/README_zh.md) 与 [Paseo 插件](plugins/paseo/README_zh.md) 使用说明。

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

- **Grimsel 生态**：[Grimsel](https://github.com/liusmycroft/grimsel) · [Grimsel Analyzer](https://github.com/liusmycroft/grimsel-analyzer) · [Grimsel Box](https://github.com/liusmycroft/grimsel-box) · [grimsel.dev](https://grimsel.dev)
- **上游致谢**：Grimsel 基于官方上游 **[Dogwood](https://github.com/dogwood-policy/dogwood)**（`=1.2.0`）时序 Cedar 策略语言与求值库构建，并复用了源自 **[Strands Box](https://github.com/strands-agents/box)** 的沙箱 Shell 与出口网关机制层组件。
- **开源协议**：基于 [Apache License 2.0](LICENSE) 发布，上游版权与归属声明保留在 [NOTICE](NOTICE)。

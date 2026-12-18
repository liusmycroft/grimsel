# Grimsel — OpenHands Canvas 扩展插件

[English](README.md) | 简体中文

本扩展将 **Grimsel** 以原生 Canvas Extension 形式集成到 OpenHands，既提供 `/grimsel` 完整安全控制台（运行时治理、实时审计与部署前静态策略分析），也提供按会话隔离的 **Grimsel** 运行时侧边栏面板。

## 核心功能

- **完整控制台（`/grimsel`）**：在 OpenHands 内直接管理策略、查看受控 Agent 与污点状态、浏览实时审计流并调用 Grimsel Analyzer 执行静态分析。
- **会话级运行时面板（`grimsel-runtime`）**：仅展示当前会话对应的受控 Agent、污点标签、隔离操作与 Deny 审计流。
- **普通会话严格隔离**：在未启用 Grimsel 保护的普通 OpenHands 会话中，面板明确提示当前未启用保护，并引导使用 `Claude Code · Grimsel`、`Codex · Grimsel` 或 `OpenCode · Grimsel` 发起受保护会话。

## 快速启用（推荐）

使用 `grimsel` CLI 自动完成安装、配置与配对：

```bash
# 启动全新 Grimsel + OpenHands 栈
grimsel openhands

# 或接入已有的 OpenHands 实例
grimsel openhands attach
```

启动后，在 OpenHands 导航栏打开 `/grimsel` 进入完整控制台，或在任意受保护会话侧边栏打开 **Grimsel** 面板。

## 手动构建与安装

如需自行构建并安装扩展包：

```bash
cd plugins/openhands
npm install
npm run build
```

通过 OpenHands Canvas Extensions API 加载构建产物目录 `plugins/openhands/dist/`。

可在扩展顶部栏点击 **端点设置** 配置地址，或向扩展存储写入 `config.json`：

```json
{
  "grimselUrl": "http://127.0.0.1:8000",
  "useMock": false
}
```

- 当 OpenHands 与 Grimsel 共用统一网关代理时，可将 `grimselUrl` 设为 `"/"`（或设置 `"dboxBaseUrl": "/api/dbox"`）。
- 本机或独立配对部署时，可将 `grimselUrl` 设为 `"http://127.0.0.1:8000"` 或对应的 Grimsel 网关地址。
- 扩展不接受通过 URL 查询参数传递 Admin Key，也不将敏感凭证写入 `config.json`。

## 本地开发与测试

```bash
cd plugins/openhands
npm install
npm run typecheck
npm test

# 启动内置 Mock 数据的独立预览服务
npm run dev
# 访问：http://127.0.0.1:5174/?conversation_id=oh-conv-88&mock=true&embedded=true
```

独立预览支持的查询参数：

| 参数 | 说明 | 示例 |
|---|---|---|
| `conversation_id` | 将运行时视图限定到指定会话 | `oh-conv-88` |
| `grimsel_url` | Grimsel 统一网关地址（自动推导 `/api/dbox` 与 `/api/analyzer`） | `http://127.0.0.1:8000` |
| `dbox_url` / `analyzer_url` | 单独覆盖 PDP 或 Analyzer 接口地址 | `http://127.0.0.1:8080/v1` |
| `panel` | 初始激活面板（`panel1` 或 `panel2`） | `panel1` |
| `mock` | 是否启用内置 Mock 数据（`true` 或 `false`） | `true` |
| `embedded` | 是否使用紧凑嵌入布局（`true` 或 `false`） | `true` |

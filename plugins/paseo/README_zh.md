# Grimsel — Paseo 插件

[English](README.md) | 简体中文

本插件将 Paseo（`>=0.21.4`）接入 **Grimsel** 控制面与 **Grimsel Box** 沙箱运行时，注册三个按需启用的受管 Provider，同时保持普通 Paseo Provider 原样运行。

随插件包分发的英文应用内概览见 [OVERVIEW.md](OVERVIEW.md)。

## 受管 Provider

| Provider ID | Paseo 界面显示名称 | 默认 ACP 命令 | 命令覆盖环境变量 |
|---|---|---|---|
| `grimsel-claude` | Claude Code · Grimsel | `claude-agent-acp` | `GRIMSEL_PASEO_CLAUDE_ACP_CMD` |
| `grimsel-codex` | Codex · Grimsel | `codex-acp` | `GRIMSEL_PASEO_CODEX_ACP_CMD` |
| `grimsel-opencode` | OpenCode · Grimsel | `opencode acp` | `GRIMSEL_PASEO_OPENCODE_ACP_CMD` |

## 安装与快速上手

1. 在运行 Paseo 守护进程的主机上执行一键配对命令：

   ```bash
   grimsel paseo
   ```

   该命令会自动安装插件、生成 `~/.grimsel/paseo-pairing.json`（可通过 `GRIMSEL_PASEO_PAIRING_FILE` 覆盖），并关联包含 `strands-box` 与 `run-paseo-in-grimsel-box.sh` 的运行时包。

2. 在 Paseo 中新建 Agent，并在 Provider 选择器中选择 **Claude Code · Grimsel**、**Codex · Grimsel** 或 **OpenCode · Grimsel**。

3. 如需无损移除 Paseo 集成组件（保留用户数据）：

   ```bash
   grimsel paseo detach
   ```

## 常用配置说明

执行 `grimsel paseo` 后通常无需手动配置；如需覆盖默认项：

- **端点与启动器路径**：可在 Paseo 插件设置中配置 `dboxUrl`、`webConsoleUrl`、`wrapperPath`、`stateRoot`，或通过守护进程环境变量 `GRIMSEL_URL`、`GRIMSEL_WEB_CONSOLE_URL`、`GRIMSEL_PASEO_WRAPPER_PATH`、`GRIMSEL_BOX_BIN`、`GRIMSEL_BOX_RUNTIME_MANIFEST` 覆盖。
- **Admin Key**：按优先级依次读取守护进程 `0600` 密钥文件（`GRIMSEL_PASEO_SECRET_FILE`）→ `GRIMSEL_ADMIN_KEY`（兼容回退 `GRIMSEL_ADMIN_TOKEN` / `DBOX_ADMIN_TOKEN`）→ `~/.grimsel/paseo-pairing.json`。
- **策略分组**：`groupMode` 默认为 `per-workspace`，同一工作区内的受管 Agent 共享风险与信息流状态，不同工作区相互隔离。

## 本地开发与测试

```bash
cd plugins/paseo
npm install
npm run typecheck
npm test
```

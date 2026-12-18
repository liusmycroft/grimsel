# Grimsel — Paseo Plugin

English | [简体中文](README_zh.md)

This plugin connects Paseo (`>=0.21.4`) to the **Grimsel** control plane and **Grimsel Box** sandbox runtime. It registers three opt-in managed providers while leaving ordinary Paseo providers untouched.

For the concise in-app plugin summary shipped with the package, see [OVERVIEW.md](OVERVIEW.md).

## Managed Providers

| Provider ID | Paseo Picker Label | Default ACP Command | Command Override Env |
|---|---|---|---|
| `grimsel-claude` | Claude Code · Grimsel | `claude-agent-acp` | `GRIMSEL_PASEO_CLAUDE_ACP_CMD` |
| `grimsel-codex` | Codex · Grimsel | `codex-acp` | `GRIMSEL_PASEO_CODEX_ACP_CMD` |
| `grimsel-opencode` | OpenCode · Grimsel | `opencode acp` | `GRIMSEL_PASEO_OPENCODE_ACP_CMD` |

## Installation & Quick Start

1. Pair the Grimsel control plane and Grimsel Box runtime on your Paseo daemon host:

   ```bash
   grimsel paseo
   ```

   This installs the plugin, writes `~/.grimsel/paseo-pairing.json` (overridable via `GRIMSEL_PASEO_PAIRING_FILE`), and links the runtime bundle containing `strands-box` and `run-paseo-in-grimsel-box.sh`.

2. Open Paseo, create a new agent, and choose **Claude Code · Grimsel**, **Codex · Grimsel**, or **OpenCode · Grimsel**.

3. To remove the integration cleanly without touching user data:

   ```bash
   grimsel paseo detach
   ```

## Configuration Highlights

Most users need no manual configuration after `grimsel paseo`. When overriding defaults:

- **URLs & wrapper**: Set in Paseo plugin settings (`dboxUrl`, `webConsoleUrl`, `wrapperPath`, `stateRoot`) or via daemon environment variables (`GRIMSEL_URL`, `GRIMSEL_WEB_CONSOLE_URL`, `GRIMSEL_PASEO_WRAPPER_PATH`, `GRIMSEL_BOX_BIN`, `GRIMSEL_BOX_RUNTIME_MANIFEST`).
- **Admin Key**: Resolved in order from daemon `0600` secret file (`GRIMSEL_PASEO_SECRET_FILE`) > `GRIMSEL_ADMIN_KEY` (with legacy `GRIMSEL_ADMIN_TOKEN` / `DBOX_ADMIN_TOKEN` fallback) > `~/.grimsel/paseo-pairing.json`.
- **Policy grouping**: `groupMode` defaults to `per-workspace` so managed agents in the same workspace share risk and taint state while staying isolated across workspaces.

## Local Development & Testing

```bash
cd plugins/paseo
npm install
npm run typecheck
npm test
```

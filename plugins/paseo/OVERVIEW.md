# Grimsel

Grimsel connects Paseo to a Grimsel policy control plane (`dbox-server`) and a Grimsel Box sandbox runtime (`grimsel-box`). It registers three opt-in, fail-closed managed ACP providers while leaving all ordinary Paseo providers (`claude`, `codex`, `opencode`, etc.) completely untouched.

## Managed Providers

Installing this optional plugin adds three dedicated Grimsel providers to Paseo's provider picker:

| Provider ID | Label | Default ACP Command | Command Override Env |
|---|---|---|---|
| `grimsel-claude` | Claude Code · Grimsel | `claude-agent-acp` | `GRIMSEL_PASEO_CLAUDE_ACP_CMD` |
| `grimsel-codex` | Codex · Grimsel | `codex-acp` | `GRIMSEL_PASEO_CODEX_ACP_CMD` |
| `grimsel-opencode` | OpenCode · Grimsel | `opencode acp` | `GRIMSEL_PASEO_OPENCODE_ACP_CMD` |

- Ordinary Paseo providers run with zero overhead and zero Grimsel dependency, even if the Grimsel control plane is stopped.
- Managed `grimsel-*` providers enforce fail-closed protection: sessions launch inside `grimsel-box` via `run-paseo-in-grimsel-box.sh` with short-lived per-agent scoped credentials and `GRIMSEL_*` environment variables, and refuse to open if sandbox wrapping is unavailable.

## Quick Start

### 1. Pair Grimsel and Grimsel Box

Run the bootstrap command on your Paseo daemon host:

```bash
grimsel paseo
```

This writes `~/.grimsel/paseo-pairing.json` (overridable via `GRIMSEL_PASEO_PAIRING_FILE`) and links the Grimsel Box runtime bundle at `~/.grimsel/runtimes/current/runtime-manifest.json`. The plugin discovers the control plane, Web Console URL, admin key, launcher wrapper, and `strands-box` binary automatically.

### 2. Start a Managed Agent

Create a new agent in Paseo and pick **Claude Code · Grimsel**, **Codex · Grimsel**, or **OpenCode · Grimsel**.

Inside Paseo, the plugin provides:

- A composer status pill for managed `grimsel-*` agents reflecting live heartbeat state (`starting`, `protected`, `degraded`, `quarantined`, or `failed`), hidden for ordinary agents.
- Agent and workspace runtime panels showing protection status, taint labels, live audit events with one-time declassification approval, and a read-only `.dw` policy viewer.
- A global overview screen for control-plane health, group quotas, egress budgets, and managed agents, with deep links to the Grimsel Web Console (`http://127.0.0.1:8000`) for policy editing and static analysis.

## Requirements

- Paseo daemon and app `>=0.21.4`.
- Linux or macOS on the Paseo daemon host (client panels work on desktop, web, iOS, and Android).
- Target ACP CLI on `PATH` (`claude-agent-acp`, `codex-acp`, and/or `opencode`).
- Reachable Grimsel PDP (`dbox-server`, default `http://127.0.0.1:8080`) and Grimsel Box runtime bundle (`strands-box` + `run-paseo-in-grimsel-box.sh`).

## Configuration

**Discovery precedence**: Explicit plugin settings > daemon environment variables (`GRIMSEL_URL`, `GRIMSEL_WEB_CONSOLE_URL`, `GRIMSEL_PASEO_WRAPPER_PATH`, `GRIMSEL_BOX_BIN`, `GRIMSEL_BOX_RUNTIME_MANIFEST`) > `~/.grimsel/paseo-pairing.json` > `~/.grimsel/runtimes/current/runtime-manifest.json` > built-in defaults.

**Admin Key precedence**: Daemon `0600` secret file (`GRIMSEL_PASEO_SECRET_FILE`) > `GRIMSEL_ADMIN_KEY` (legacy `GRIMSEL_ADMIN_TOKEN` / `DBOX_ADMIN_TOKEN` fallback) > `paseo-pairing.json`.

Key settings:

- `dboxUrl` / `webConsoleUrl`: Optional URL overrides (leave empty to auto-discover).
- `wrapperPath`: Optional absolute path override for `run-paseo-in-grimsel-box.sh`.
- `stateRoot`: Root directory for per-agent `GRIMSEL_BOX_DIR` state folders (default `/tmp/grimsel-box-paseo-state`).
- `groupMode` / `fixedGroupId`: Group agents `per-workspace` (default) or under a single `fixed` group ID (default `paseo`).
- `defaultTokenTtlSecs`: Validity window (`60`–`604800`, default `86400`) for issued per-agent Agent Keys (`POST /v1/keys`).
- `nonAmbientProviders`: Provider IDs that require explicit Delegation Permits (`require_delegation: true`).
- `notifyOnDeny`: Stream policy denials as Paseo notifications (default `true`).
- `wrapTerminals` / `wrapCommands` / `wrapAllLegacyProviders`: Optional launch-wrap toggles (all `false` by default).

## Operational Notes

- Admin credentials remain on the Paseo daemon host and are never sent to client views.
- Model API keys stay outside the sandbox and are injected by the `grimsel-box` egress proxy when configured in provider templates.
- Managed providers use stdio ACP, avoiding reverse localhost callbacks across Linux private network namespaces.
- Expiring scoped tokens are renewed in the background, while already-running sandbox processes inherit launch-time credentials and must be reopened to use a newly rotated token.
- Policy editing, rollback, and Grimsel Analyzer static verification are performed in the Grimsel Web Console.

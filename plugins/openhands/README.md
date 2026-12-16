# Grimsel — OpenHands Canvas Extension

English | [简体中文](README_zh.md)

This extension integrates **Grimsel** directly into OpenHands as a native Canvas Extension. It exposes both the full Grimsel security console at `/grimsel` (runtime governance, live audit stream, and pre-deployment static policy analysis) and a conversation-scoped **Grimsel** runtime panel inside individual chats.

## What It Provides

- **Full Console (`/grimsel`)**: Manage policies, inspect active agents and taint labels, review audit streams, and run Grimsel Analyzer checks inside OpenHands.
- **Conversation Runtime Panel (`grimsel-runtime`)**: Displays only the protected agents, taint status, quarantine controls, and Deny events belonging to the active conversation.
- **Strict Isolation for Unmanaged Chats**: Ordinary OpenHands conversations without a Grimsel-protected agent display an inactive notice and prompt you to launch a protected session using `Claude Code · Grimsel`, `Codex · Grimsel`, or `OpenCode · Grimsel`.

## Quick Start (Recommended)

Use the `grimsel` CLI to install, configure, and pair the extension automatically:

```bash
# Launch a turnkey Grimsel + OpenHands stack
grimsel openhands

# Or attach Grimsel to an existing OpenHands instance
grimsel openhands attach
```

Once running, open `/grimsel` from OpenHands navigation for the full console, or open the **Grimsel** side panel inside any protected conversation.

## Manual Build & Installation

If you are building or installing the extension manually:

```bash
cd plugins/openhands
npm install
npm run build
```

Install the built `plugins/openhands/dist/` directory through the OpenHands Canvas Extensions API.

Configure the control-plane endpoint using the in-page **Endpoint Settings** bar or by writing `config.json` in extension storage:

```json
{
  "grimselUrl": "http://127.0.0.1:8000",
  "useMock": false
}
```

- Set `"grimselUrl": "/"` (or `"dboxBaseUrl": "/api/dbox"`) when OpenHands and Grimsel share a unified gateway proxy.
- Set `"grimselUrl": "http://127.0.0.1:8000"` (or your paired Grimsel gateway URL) for direct local or daemon pairing.
- Admin tokens are never accepted from URL query parameters and are not persisted in `config.json`.

## Local Development & Testing

```bash
cd plugins/openhands
npm install
npm run typecheck
npm test

# Start standalone preview with built-in mock data
npm run dev
# Open: http://127.0.0.1:5174/?conversation_id=oh-conv-88&mock=true&embedded=true
```

Standalone preview query parameters:

| Parameter | Purpose | Example |
|---|---|---|
| `conversation_id` | Scope the runtime view to a specific conversation | `oh-conv-88` |
| `grimsel_url` | Unified Grimsel gateway URL (derives `/api/dbox` and `/api/analyzer`) | `http://127.0.0.1:8000` |
| `dbox_url` / `analyzer_url` | Override PDP or Analyzer API base URLs directly | `http://127.0.0.1:8080/v1` |
| `panel` | Initial active console panel (`panel1` or `panel2`) | `panel1` |
| `mock` | Enable built-in mock backend (`true` or `false`) | `true` |
| `embedded` | Use compact embedded layout (`true` or `false`) | `true` |

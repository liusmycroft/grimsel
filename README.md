# Grimsel

English | [简体中文](README_zh.md)

**Grimsel** is a centralized authorization control plane and runtime governance platform for AI agents. It coordinates policies, delegation boundaries, cross-agent information flow, egress budgets, and live audit trails across multiple agent processes and hosts.

Grimsel is the central component of a three-part agent security stack:

- **[Grimsel](https://github.com/liusmycroft/grimsel)** (this repository): Centralized Policy Decision Point (PDP), Web Console, platform integrations (OpenHands & Paseo), and the `grimsel` lifecycle CLI.
- **[Grimsel Analyzer](https://github.com/liusmycroft/grimsel-analyzer)**: Pre-deployment static verification engine for temporal Cedar policies, catching privilege escalation and boundary defects before rollout.
- **[Grimsel Box](https://github.com/liusmycroft/grimsel-box)**: OS-level sandbox runtime that isolates agent execution and enforces Grimsel decisions fail-closed.

Documentation and overview: [https://grimsel.dev](https://grimsel.dev)

## How It Works

```mermaid
flowchart LR
    Analyzer["Grimsel Analyzer<br/>Pre-deployment Static Verification"] -.->|"Verified .dw Policy"| PDP
    Console["Web Console & grimsel CLI"] -->|"Policy Hot Reload & Audit"| PDP
    subgraph Control["Grimsel Control Plane"]
        PDP["Centralized PDP<br/>Dogwood 1.2.0 + Delegation + IFC"]
    end
    BoxA["Agent A<br/>Grimsel Box / PEP Node"] -->|"Authorize & Record"| PDP
    BoxB["Agent B<br/>Grimsel Box / PEP Node"] -->|"Authorize & Record"| PDP
```

- **Centralized PDP & Distributed PEPs**: Agents execute inside isolated `grimsel-box` sandboxes or lightweight `dbox-node` enforcement proxies. Every mediated shell, filesystem, network egress, or MCP operation is checked against the central PDP before proceeding, failing closed if the PDP denies or becomes unreachable.
- **Temporal Cedar Policy Engine**: Built on the official upstream **Dogwood** (`=1.2.0`) temporal policy language (`.dw`), allowing rules to react to recent activity across agents in the same group, enforce shared egress byte budgets, and apply policy hot reloads without restarting running agents.
- **Delegation Chain Verification**: Multi-hop agent handoffs carry cryptographically attenuated delegation tokens so downstream agents cannot widen scopes, escalate privileges, or drop inherited obligations.
- **Cross-Agent Information Flow Control (IFC) & Audit Stream**: Confidentiality and integrity labels propagate across agent messages, shared files, HTTP egress, and MCP calls to block unintended exfiltration or untrusted destructive actions, while streaming real-time decisions and alerts to the Web Console.

## Installation

### Option 1: Install the `grimsel` CLI (Recommended)

Install the prebuilt CLI binary via [deploy/install.sh](deploy/install.sh):

```bash
curl -fsSL https://raw.githubusercontent.com/liusmycroft/grimsel/master/deploy/install.sh | sh
```

You can also run an integration immediately after installation:

```bash
curl -fsSL https://raw.githubusercontent.com/liusmycroft/grimsel/master/deploy/install.sh | sh -s -- openhands
curl -fsSL https://raw.githubusercontent.com/liusmycroft/grimsel/master/deploy/install.sh | sh -s -- paseo
```

### Option 2: Build from Source

Building the Rust workspace requires Rust 2024 edition (`1.98.1`) and a sibling checkout of `grimsel-box`. Full Docker Compose builds with static analysis also use a sibling checkout of `grimsel-analyzer`:

```text
<workspace>/
├── grimsel/            # This repository
├── grimsel-box/        # Required sibling repo for Rust workspace builds
└── grimsel-analyzer/   # Optional sibling repo (required for Docker Compose analyzer-service)
```

```bash
git clone https://github.com/liusmycroft/grimsel.git
git clone https://github.com/liusmycroft/grimsel-box.git
cd grimsel
cargo +1.98.1 build --release -p dbox-cli --bin grimsel
```

## Quick Start

### 1. Turnkey OpenHands or Paseo Integration

| Platform | Command | Next Step |
|---|---|---|
| Fresh OpenHands stack | `grimsel openhands` | Open the UI and start a session with `Claude Code · Grimsel`, `Codex · Grimsel`, or `OpenCode · Grimsel` |
| Existing OpenHands instance | `grimsel openhands attach` | Pick a `· Grimsel` managed agent in a new conversation (supports `--url`, `--in-place`, and `--kubernetes`) |
| Paseo integration | `grimsel paseo` | Select `Claude Code · Grimsel`, `Codex · Grimsel`, or `OpenCode · Grimsel` in Paseo's provider picker |

Common lifecycle and diagnostic commands:

```bash
grimsel status               # Inspect control plane, OpenHands, and Paseo health (--json supported)
grimsel doctor               # Check Docker, isolation readiness, ports, runtime manifest, and Paseo
grimsel open                 # Open the Grimsel Web Console in your browser (--no-open prints URL only)
grimsel upgrade              # Manifest-driven upgrade with automatic backup snapshot
grimsel rollback             # Restore a previous upgrade or in-place attach snapshot
grimsel openhands detach     # Remove Grimsel OpenHands artifacts without touching user data
grimsel paseo detach         # Remove Grimsel Paseo plugin, pairing file, and runtime bundle
```

Pinned container images and release assets are listed in [deploy/release-manifest.json](deploy/release-manifest.json).

### 2. Run the Full Control Plane with Docker Compose

With sibling `../grimsel-box` and `../grimsel-analyzer` checked out, start the complete stack (`dbox-server`, `analyzer-service`, `web`, and `gateway`) via [docker-compose.yml](docker-compose.yml):

```bash
docker compose --env-file deploy/dev.env.example up --build
```

The unified gateway listens on `http://127.0.0.1:8000`:

- `/` — Grimsel Web Console (Runtime Governance & Audit + Static Policy Analyzer)
- `/api/dbox/*` — Centralized PDP API (`dbox-server`)
- `/api/analyzer/*` — Pre-deployment static analysis API (`grimsel-analyzer`)

Use [deploy/dev.env.example](deploy/dev.env.example) for local loopback development only; supply unique `DBOX_ADMIN_TOKEN` and `DBOX_DELEGATION_KEY` values in shared or production environments (or let `grimsel openhands` / `grimsel paseo` generate `0600` credentials automatically under `~/.grimsel/credentials.env`).

### 3. Direct PDP / PEP Usage & Connecting Grimsel Box

Start the PDP directly and test mediated execution or hot policy updates:

```bash
cargo +1.98.1 build --workspace

# Start the centralized PDP on loopback
./target/debug/dbox-server \
  --listen 127.0.0.1:8080 \
  --db ./data/dbox-pdp.redb \
  --policy ./examples/cross_agent_risk.dw

# Run a mediated shell command from a PEP node
./target/debug/dbox-node shell \
  --pdp http://127.0.0.1:8080 \
  --agent-id agent-a \
  --home "$HOME" \
  --bind "$HOME/proj:$HOME/proj" \
  --cmd "echo hello"

# Hot-reload policies and query audit events
./target/debug/dbox-node policy push --pdp http://127.0.0.1:8080 --file ./examples/delegation_and_ifc.dw
./target/debug/dbox-node events --pdp http://127.0.0.1:8080 --limit 20
```

You can also run the self-contained end-to-end walkthrough with `bash examples/demo.sh`.

- **Connect Grimsel Box**: Configure the `[grimsel]` section in `box.toml` (pointing to your PDP URL and scoped token) to run full OS-sandboxed agents backed by this control plane.
- **Integrate Grimsel Analyzer**: Analyze `.dw` policies before pushing them either from the Web Console Analyzer panel or with the standalone `grimsel-analyzer` CLI.
- **Platform Plugins**: See [plugins/README.md](plugins/README.md) for [OpenHands](plugins/openhands/README.md) and [Paseo](plugins/paseo/README.md) setup guides.

## Running Tests & Verification

```bash
# Rust workspace unit + end-to-end regression suite
cargo +1.98.1 test --workspace

# Web console and platform plugin test suites
(cd web && npm test)
(cd plugins/openhands && npm test)
(cd plugins/paseo && npm test)
```

For reproducible benchmark suites and formal model verification, see [bench/README.md](bench/README.md) and [formal/README.md](formal/README.md).

## Ecosystem, Attribution & License

- **Grimsel Ecosystem**: [Grimsel](https://github.com/liusmycroft/grimsel) · [Grimsel Analyzer](https://github.com/liusmycroft/grimsel-analyzer) · [Grimsel Box](https://github.com/liusmycroft/grimsel-box) · [grimsel.dev](https://grimsel.dev)
- **Upstream Projects**: Grimsel builds on the official **[Dogwood](https://github.com/dogwood-policy/dogwood)** (`=1.2.0`) temporal Cedar policy language and evaluation crates, and reuses sandbox shell/egress mechanism crates originating from **[Strands Box](https://github.com/strands-agents/box)**.
- **License**: Licensed under the [Apache License 2.0](LICENSE). Upstream copyright and attribution notices are preserved in [NOTICE](NOTICE).

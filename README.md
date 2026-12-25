# Grimsel

[![Website](https://img.shields.io/badge/Website-grimselstack.com-2563eb.svg)](https://grimselstack.com)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

English | [简体中文](README_zh.md) | [Website (grimselstack.com)](https://grimselstack.com)

**Grimsel** is a centralized authorization control plane and runtime governance platform for AI agents. It coordinates policies, delegation boundaries, cross-agent information flow, egress budgets, controlled release workflows, and live audit trails across multiple agent processes and hosts.

Grimsel is the central component of a three-part agent security stack:

- **[Grimsel](https://github.com/liusmycroft/grimsel)** (this repository): Centralized Policy Decision Point (`dbox-server`), read-only auto-review daemon (`dbox-redactor`), Web Console, platform integrations (OpenHands & Paseo), and the `grimsel` CLI.
- **[Grimsel Analyzer](https://github.com/liusmycroft/grimsel-analyzer)**: Pre-deployment static verification engine for temporal Cedar policies and Security Model Bundles, catching privilege escalation and information-flow defects before rollout.
- **[Grimsel Box](https://github.com/liusmycroft/grimsel-box)**: OS-level sandbox runtime that isolates agent execution and enforces Grimsel decisions fail-closed.

Explore the architecture, guides, and live overview at [grimselstack.com](https://grimselstack.com).

## Architecture

![Grimsel Architecture](docs/assets/architecture-en.svg)

### Security Model

Grimsel separates declarative authorization rules, authoritative runtime state transitions, and objective system facts into three layers compiled into a single immutable **Security Model Bundle** (`model_hash`):

1. **Policy Layer (`deploy/dbox-server/policies/*.dw`)**: Deterministic layered **Dogwood** (`=1.2.0`) temporal Cedar policies evaluated across four layers (`global` → `role` → `workspace` → `resource`). All production and turnkey deployments load `deploy/dbox-server/policies/` as the canonical policy pack (`examples/standalone-policy.dw` is a standalone single-file reference for examples and tests). Information-flow egress guards and release rules are written explicitly in `.dw` using positive set-inclusion checks over white-box context fields (`conf_classes`, `integ_classes`, `payload_conf_classes`, `payload_integ_classes`, `res_tags`, and `transition.*`), enabling `grimsel-analyzer` to verify the complete bundle via `GET /v1/verification/bundle`.
2. **Runtime Kernel (`dbox-server`)**: The server-authoritative execution engine that enforces fail-closed decisions and tracks runtime state: dual-lattice confidentiality/integrity taint propagation, attenuated multi-hop delegation chains, shared egress and typed-channel bit budgets, durable file completion records, single-use release approval verification, and real-time SSE audit streams, exposing APIs to the optional read-only `dbox-redactor` daemon, Web Console, and `grimsel` CLI.
3. **Global Registry (`registry.toml`)**: A concise two-block declarative inventory (`[[agents]]` and `[[resources]]`, plus optional `[roles]` inheritance) describing objective facts only—zero authorization logic. Agents declare roles, wildcard fallbacks, workspace scopes, peer endpoints, and delegation requirements; resources declare unified shorthand matchers (`fs:`, `net:`, `http:`, `mcp:`, `channel:`), namespaced tags (`secret:*`, `meta:*`, `untrusted:*`, `res:*`), shared external stores (`shared = true`), and bounded-enum channels (`enum_values`, `max_bits`), backed by `dbox-proto` (Schema v2.1.0), server-side CAS versioning, and `redb` persistence.

### Example Global Registry & White-Box Policy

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

### Label-Class Projection, `meta:*`, and Taint Recovery

- **Two-segment label projection**: Concrete confidentiality and integrity tags in `registry.toml` are projected to their first two `:`-delimited segments when exposed to `.dw` policy classes (`conf_classes`, `integ_classes`, `payload_conf_classes`, `payload_integ_classes`). For example, `secret:env:prod` projects to `secret:env` and `untrusted:mcp:issues` projects to `untrusted:mcp`.
- **`meta:*` tags**: Tags under `meta:*` taint confidentiality on metadata reads (`fs:stat`, `fs:exists`, `fs:list_dir`) as well as content reads (`fs:read`) whenever declared on a matched resource, populating `conf_classes` with their projected two-segment class (for example `meta:existence`). Use `res:*` tags when you need non-tainting structural resource annotations exposed via `context.dbox.res_tags`.
- **Integrity-taint recovery**: Clear integrity labels on a specific content-addressed object via `POST /v1/taint/endorse` (or `grimsel approval redeem --action taint:endorse`), or reset accumulated principal taint for a clean continuation by advancing the agent context epoch (`POST /v1/agent/{id}/epoch`) or closing the task (`POST /v1/task/{id}/close`).

## How the Three Components Work Together

![Grimsel Three-Component Collaboration](docs/assets/collaboration-en.svg)

- **Pre-Rollout Verification Loop (`Grimsel ↔ Grimsel Analyzer`)**: Whenever an operator updates the Global Registry or `.dw` policy files through the Web Console or `grimsel` CLI, Grimsel compiles an immutable Security Model Bundle (`model_hash`). **Grimsel Analyzer** fetches `GET /v1/verification/bundle` with an `Admin Key`, runs partitioned temporal SMT verification (`cvc5`) for policy validation, no-new-access diffs, and 4D safety perimeters, and returns a gate verdict (with concrete counterexample traces on failure) before rollout.
- **Runtime Enforcement Loop (`Grimsel ↔ Grimsel Box`)**: Managed AI agents execute inside **Grimsel Box** OS-level sandboxes. Every filesystem, shell, network, HTTP, and MCP action is intercepted by `dbox-node` and sent to `dbox-server` (`POST /v1/decide`) with a scoped `Agent Key` and optional `Delegation Permit`. Decisions are enforced fail-closed; execution results and file digests are reported back (`POST /v1/record`) to update taint and completion streams. For controlled handoffs, `dbox-redactor` scans mounted outbox files read-only (`:ro`) and submits `POST /v1/taint/declassify` once all filters pass (or marks files `Rejected` for manual `Release Approval`).

## Credential Model

Grimsel uses a two-layer, four-credential model with zero shared node secrets:

| Layer | Credential | Environment / API | Purpose |
|---|---|---|---|
| Control Plane | **Admin Key** (`<GRIMSEL_ADMIN_KEY>`) | `GRIMSEL_ADMIN_KEY` | Operator, Web Console, Analyzer, and `grimsel` CLI access to registry, policies, keys, and approvals |
| Data Plane | **Agent Key** (`<GRIMSEL_AGENT_KEY>`) | `GRIMSEL_AGENT_KEY`, `POST /v1/keys` | Per-agent, workspace- and role-scoped runtime credential for sandboxes, `dbox-node`, and `dbox-redactor` |
| Data Plane | **Delegation Permit** | Signed via `GRIMSEL_DELEGATION_KEY` (`DBOX_DELEGATION_KEY`) | Cryptographically attenuated capability carrying origin, hop count, and intersected task scope across multi-hop agent handoffs |
| Data Plane | **Release Approval** | `POST /v1/approvals` (signed via `GRIMSEL_APPROVAL_KEY` or `GRIMSEL_DELEGATION_KEY`) | Single-use, content-SHA-256 and version-bound approval authorizing controlled declassification or endorsement |

## Installation

### Option 1: Install the `grimsel` CLI (Recommended)

Install the prebuilt CLI binary via [deploy/install.sh](deploy/install.sh):

```bash
curl -fsSL https://raw.githubusercontent.com/liusmycroft/grimsel/master/deploy/install.sh | sh
```

You can also launch an integration immediately after installation:

```bash
curl -fsSL https://raw.githubusercontent.com/liusmycroft/grimsel/master/deploy/install.sh | sh -s -- openhands
curl -fsSL https://raw.githubusercontent.com/liusmycroft/grimsel/master/deploy/install.sh | sh -s -- paseo
```

Platform release bundles (`grimsel-bundle-<platform>.tar.gz`) also ship prebuilt `grimsel`, `dbox-server`, `dbox-node`, and `dbox-redactor` binaries alongside starter `registry.toml`, `policies/*.dw`, and `redactor.example.toml` templates.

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
| Paseo integration | `grimsel paseo` | Select `Claude Code · Grimsel`, `Codex · Grimsel`, or `OpenCode · Grimsel` in Paseo's provider picker (pass `--grimsel-url <url> --admin-key <key>` to pair with an existing remote PDP) |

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

- `/` — Grimsel Web Console (Runtime Governance, Global Registry, Audit & Static Policy Analyzer)
- `/api/dbox/*` — Centralized PDP API (`dbox-server`)
- `/api/analyzer/*` — Pre-deployment static analysis API (`grimsel-analyzer`)

Use [deploy/dev.env.example](deploy/dev.env.example) for local loopback development only; supply unique `GRIMSEL_ADMIN_KEY` and `DBOX_DELEGATION_KEY` values in shared or production environments (or let `grimsel openhands` / `grimsel paseo` generate `0600` credentials automatically under `~/.grimsel/credentials.env`).

### 3. Direct PDP / PEP Usage & Connecting Grimsel Box

Start `dbox-server` with a unified registry and layered policy directory, issue an Agent Key, and run mediated commands:

```bash
cargo +1.98.1 build --workspace

# Export Admin Key and signing key for local loopback usage
# (GRIMSEL_APPROVAL_KEY defaults to GRIMSEL_DELEGATION_KEY / DBOX_DELEGATION_KEY when unset)
export GRIMSEL_ADMIN_KEY=<GRIMSEL_ADMIN_KEY>
export GRIMSEL_DELEGATION_KEY=k1=local-dev-signing-key-replace-me
mkdir -p "$HOME/proj"

# Start the centralized PDP on loopback using the canonical production policy directory
# (examples/standalone-policy.dw is a standalone single-file example/test reference only)
./target/debug/dbox-server \
  --listen 127.0.0.1:8080 \
  --db ./data/dbox-pdp.redb \
  --registry ./deploy/dbox-server/registry.toml \
  --policy-dir ./deploy/dbox-server/policies

# Issue a scoped Agent Key (uses GRIMSEL_ADMIN_KEY from the environment)
./target/debug/grimsel key create --agent-id agent-coder-1 --workspace default --role coder --ttl 3600

# Run a mediated shell command from a PEP node
GRIMSEL_AGENT_KEY=<GRIMSEL_AGENT_KEY> \
./target/debug/dbox-node shell \
  --pdp http://127.0.0.1:8080 \
  --agent-id agent-coder-1 \
  --home "$HOME" \
  --bind "$HOME/proj:$HOME/proj" \
  --cmd "echo hello"
```

- **Connect Grimsel Box**: Configure the `[grimsel]` section in `box.toml` (pointing to your PDP URL and `Agent Key`) to run OS-sandboxed agents backed by this control plane.
- **Integrate Grimsel Analyzer**: Analyze `.dw` policies and the active Security Model Bundle either from the Web Console Analyzer panel or with `grimsel-analyzer perimeter --grimsel-schema --preset grimsel-standard --registry deploy/dbox-server/registry.toml --policy <policy.dw>` (pass `--policy` explicitly, and use `perimeter` or `analyze`, not `validate`, for preset perimeter checks). For the multi-document production pack under `deploy/dbox-server/policies/`, assemble sorted `.dw` files or fetch `GET /v1/verification/bundle`.
- **Platform Plugins**: See [plugins/README.md](plugins/README.md) for [OpenHands](plugins/openhands/README.md) and [Paseo](plugins/paseo/README.md) setup guides.

## Auto-Review Daemon (`dbox-redactor`)

Grimsel includes an optional, read-only auto-review daemon (`dbox-redactor`) that automates safe handoff declassification over open public APIs without requiring write access to agent sandboxes:

- Subscribes to file completion events via `GET /v1/operations/completions` (durable backfill) and `GET /v1/operations/completions/stream` (live SSE) using a scoped `Agent Key` (for example the `env-redactor` role in [deploy/dbox-server/policies/12-role-redactor.dw](deploy/dbox-server/policies/12-role-redactor.dw)).
- Reads matched outbox files from a read-only (`:ro`) mount (supporting both container paths such as `/workspace/outbox` and home-folded `dbox-node` paths such as `~/proj/outbox`), verifies symlink/traversal safety and SHA-256 content integrity, and evaluates built-in linear-time secret detection presets (`secrets-default`), custom regex rules (`deny` / `allow`), and optional isolated external script filters (cleared environment, stdin streaming, bounded timeout and output, fail-closed). Keep `max_file_bytes` within `dbox-node`'s 4 MiB (`4,194,304` byte) completion hashing cap so every completed regular file arrives with a verified SHA-256 digest.
- Submits version-bound `POST /v1/taint/declassify` transitions only when every configured filter passes and carried confidentiality classes stay within `allowed_conf_classes`; otherwise marks the completion `Rejected` via `PATCH /v1/operations/completions/{id}/status` (requiring explicit `.dw` permission on `Box::Action::"operation:review_status"`) for operator approval.

Run via the `grimsel` CLI or the optional Docker Compose profile:

```bash
# 1. Mint a scoped Agent Key for the redactor role
export GRIMSEL_REDACTOR_KEY="$(grimsel key create --agent-id redactor --workspace prod-service --role env-redactor --json | jq -r .key)"

# 2. Dry-run the configured filter pipeline against a local file (offline, no server required)
grimsel redactor test --config deploy/dbox-server/redactor.example.toml --file ./handoff.md

# 3a. Host-local run: create ~/.grimsel/config and your host outbox directory, copy the
#     example template, and apply its host-local stanza (writable cursor_file such as
#     ./redactor-cursor.json, sandbox_prefix = "~/proj/outbox" mapped to "$HOME/proj/outbox",
#     and matching include_globs/exclude_globs)
mkdir -p ~/.grimsel/config "$HOME/proj/outbox"
cp deploy/dbox-server/redactor.example.toml ~/.grimsel/config/redactor.toml
grimsel redactor status
grimsel redactor start

# 3b. Or start alongside Docker Compose (reuses the dbox-server image with a read-only outbox mount)
GRIMSEL_REDACTOR_KEY="$GRIMSEL_REDACTOR_KEY" \
GRIMSEL_REDACTOR_OUTBOX_DIR=/path/to/outbox \
  docker compose --env-file deploy/dev.env.example --profile redactor up --build
```

All completion, status-update, declassification, and approval endpoints are public HTTP/SSE APIs, so external DLP scanners, ticketing systems, or custom review services can integrate directly using the same workflow.

## Built-in Policy Packs (`grimsel pack`)

Grimsel embeds six parameterized policy packs under [packs/](packs/), each bundling a manifest (`pack.toml`), Global Registry (`registry.toml`), safety perimeter (`perimeter.json`), layered Dogwood policies (`policies/*.dw`), and optional `dbox-redactor` configs (`redactor*.toml`).

| Pack ID | Shelf | Tier | Primary Scope |
|---|---|---|---|
| `starter-dev` | `quickstart` | `L1-starter` | Coding-agent baseline with credential blocks, SSRF/privilege guards, and approved LLM/package registries |
| `cloud-devsecops-genai` | `scenario` | `L2-standard-plus` | Cloud DevSecOps & GenAI/MCP defense-in-depth with IaC/CLI guards, prompt-injection barriers, and redactor handoff |
| `finance-mlps3-zero-exfil` | `compliance` | `L3-strict` | Zero-exfiltration controls for MLPS 2.0 Level 3, PCI DSS v4.0, and RMiT with non-transitive separation of duties and WORM locks |
| `saas-privacy-residency` | `compliance` | `L2-standard-plus` | Cross-border EU/CN data residency and PII isolation aligned with SOC 2, ISO/IEC 27001, GDPR, and PIPL with dual-region redactors |
| `multi-agent-enterprise` | `workload` | `L3-strict` | Multi-BU isolation and multi-hop delegation limits with per-BU confidentiality classes and mediated A2A channels |
| `strict-airgap-research` | `workload` | `L3-strict` | Zero-internet air-gapped R&D and self-improvement pipeline controls with host mount isolation and sentinel egress freeze |

Select, verify, deploy, inspect, and roll back packs via `grimsel pack`:

```bash
# Discover built-in packs and inspect metadata, parameters, policies, and declared Agent Keys
grimsel pack list
grimsel pack list --shelf compliance
grimsel pack inspect starter-dev

# Run the 5-question selection wizard (or pass a pack ID directly) to generate pack-values.toml
grimsel pack init --out ./pack-values.toml

# Render and validate Registry/Redactor configs plus all 5 grimsel-analyzer formal gates
grimsel pack verify starter-dev --values ./pack-values.toml

# Verify and atomically commit Registry + layered policies via POST /v1/bundles/apply,
# mint declared Agent Keys into 0600 pack.env, or materialize locally with --offline / --dry-run
grimsel pack apply starter-dev --values ./pack-values.toml --out ./out/starter-dev

# Export a standalone local pack directory for customization
grimsel pack export starter-dev --out ./custom-pack --param workspace_root=/srv/app

# Inspect the active deployed pack or revoke minted keys and atomically restore the pre-pack baseline
grimsel pack status
grimsel pack detach
```

Online deployments submit the rendered Global Registry and layered `.dw` policy documents together through the atomic control-plane endpoint `POST /v1/bundles/apply` (supporting `replace` and `merge` modes with `expected_generation` CAS checks), ensuring the PDP transitions in a single `redb` transaction without partial state.

## Managing Governance via the `grimsel` CLI

Governance subcommands automatically resolve `--url` (from `--url` / `--server-url` / `--grimsel-url`, `GRIMSEL_SERVER_URL`, `GRIMSEL_PDP_URL`, `DBOX_PDP_URL`, `~/.grimsel/state.json`, or `http://127.0.0.1:8080`) and `--key` (from `--key`, `GRIMSEL_ADMIN_KEY`, `DBOX_ADMIN_TOKEN`, or `~/.grimsel/credentials.env`), and support `--json` output:

```bash
# Unified Global Registry ([[agents]], [[resources]], [roles])
grimsel registry get --toml
grimsel registry apply --file deploy/dbox-server/registry.toml --comment "initial model"
grimsel registry agent list
grimsel registry agent set agent-coder-1 --role coder --endpoint coder-1.internal:8443
grimsel registry resource list
grimsel registry resource set prod-migrations --match "fs:/workspace/migrations/**" --tag "res:migrations"
grimsel registry role set coder --parent reviewer --description "Code editing and test execution"
grimsel registry history             # Inspect generations before rollback
grimsel registry bundle              # Fetch unified Security Model Bundle (GET /v1/verification/bundle)
grimsel registry rollback --target-generation 1

# Layered policy documents
grimsel policy list
grimsel policy validate 10-role-coder --file deploy/dbox-server/policies/10-role-coder.dw --layer role --priority 10 --replay-diff
grimsel policy put 10-role-coder --file deploy/dbox-server/policies/10-role-coder.dw --layer role --priority 10 --role coder
grimsel policy disable 10-role-coder --comment "maintenance window"
grimsel policy enable 10-role-coder
grimsel policy history
grimsel policy rollback --target-generation 1
grimsel policy bundle --verification

# Agent Keys, Delegation Permits & Release Approvals
grimsel key list
grimsel key create --agent-id agent-coder-1 --workspace prod-service --role coder --ttl 3600
grimsel key revoke <key-id>
grimsel delegate issue --task-id task-42 --origin paseo-grimsel-orch --to-agent agent-coder-1 --to-workspace prod-service --scope "fs:read:path=/workspace/**" --scope "fs:write:path=/workspace/outbox/**" --ttl 600
# Valid --object-id prefixes: inode:<dev>:<ino>:<gen>, path:<canonical-path>, msg:<id>, ext:<id>, mount:<id>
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
  --reason "operator approved release"

# Completion journal & causal decision tracing
grimsel operation completions --workspace prod-service --status Ready
grimsel operation set-status 42 --status Rejected --reason "requires security sign-off"
grimsel operation trace <request-id>
```

### Control Plane REST API

All governance endpoints require Bearer authentication (`Admin Key` for management APIs; scoped `Agent Key` for workload/completion/declassification APIs):

| Area | Endpoints |
|---|---|
| Health, Metrics & Schema | `GET /v1/health`, `GET /v1/metrics`, `GET /v1/schema`, `GET /v1/verification/bundle` |
| Global Registry | `GET/PUT /v1/registry`, `GET/POST /v1/registry/agents` (v1 `GET` returns a JSON array `AgentEntry[]`), `PUT/DELETE /v1/registry/agents/{id}`, `GET/POST /v1/registry/resources` (v1 `GET` returns a JSON array `ResourceEntry[]`), `PUT/DELETE /v1/registry/resources/{id}`, `GET /v1/registry/roles`, `PUT/DELETE /v1/registry/roles/{id}`, `POST /v1/registry/rollback` |
| Policy Documents & History | `GET/PUT /v1/policies`, `POST /v1/policies/validate`, `GET /v1/policies/history`, `GET /v1/policies/history/{generation}`, `POST /v1/policies/rollback`, `GET /v1/policies/documents`, `GET/PUT/DELETE /v1/policies/documents/{doc_id}`, `PATCH /v1/policies/documents/{doc_id}/enabled`, `POST /v1/policies/documents/validate` |
| Atomic Policy Bundles | `POST /v1/bundles/apply` (`replace` / `merge` atomic commit of registry and layered policy documents with `expected_generation` CAS) |
| Roles & Resource Groups | `GET /v1/roles`, `PUT/DELETE /v1/roles/{role_id}`, `GET/PUT /v1/agents/{agent_id}/roles`, `GET /v1/resources/groups`, `GET/PUT/DELETE /v1/resources/groups/{group_id}` |
| Keys, Delegation & Approvals | `GET/POST /v1/keys`, `DELETE /v1/keys/{key_id}`, `POST /v1/keys/{key_id}/revoke`, `GET/POST /v1/tokens`, `DELETE /v1/tokens/{token_id}`, `POST /v1/tokens/{token_id}/revoke`, `POST /v1/delegate/root`, `POST /v1/approvals`, `POST /v1/taint/approval` |
| Data Plane, Operations & Audit | `POST /v1/decide`, `POST /v1/record`, `POST /v1/agents/heartbeat`, `GET /v1/events`, `GET /v1/operations/completions`, `GET /v1/operations/completions/stream`, `PATCH /v1/operations/completions/{id}/status`, `GET /v1/operations/{request_id}`, `GET /v1/audit/decisions`, `GET /v1/audit/stream` |
| Runtime Control & Taint | `GET /v1/agents`, `GET /v1/groups`, `GET /v1/taint/state`, `POST /v1/taint/declassify`, `POST /v1/taint/endorse`, `POST /v1/agent/{id}/epoch`, `POST /v1/task/{task_id}/close`, `POST/DELETE /v1/agent/{id}/quarantine`, `POST /v1/agent/{id}/risk/reset` |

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

- **Grimsel Ecosystem**: [Grimsel](https://github.com/liusmycroft/grimsel) · [Grimsel Analyzer](https://github.com/liusmycroft/grimsel-analyzer) · [Grimsel Box](https://github.com/liusmycroft/grimsel-box) · [grimselstack.com](https://grimselstack.com)
- **Upstream Projects**: Grimsel builds on the official **[Dogwood](https://github.com/dogwood-policy/dogwood)** (`=1.2.0`) temporal Cedar policy language and evaluation crates, and reuses sandbox shell/egress mechanism crates originating from **[Strands Box](https://github.com/strands-agents/box)**.
- **License**: Licensed under the [Apache License 2.0](LICENSE). Upstream copyright and attribution notices are preserved in [NOTICE](NOTICE).

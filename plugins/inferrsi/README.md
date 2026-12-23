# Grimsel — InferRSI Security Gateway Plugin

English | [简体中文](README_zh.md)

`grimsel-inferrsi` is a zero-dependency Python 3.10+ adapter package and layered Dogwood 1.2.0 policy pack that enforces isolation across five roles across four responsibilities, cross-agent Information Flow Control (IFC), hash-bound endorsement, and fail-closed promotion gates for [InferRSI](https://github.com/InferMatrixLab/InferRSI) recursive self-improvement workflows.

It operates exclusively against the public `dbox-server` HTTP API and `strands-box` configuration contract with zero modifications to the core Grimsel engine.

## Security Model & Roles

All five roles across four responsibilities (execution, evaluation, promotion, and redaction) in the Global Registry ([`templates/registry.toml`](templates/registry.toml)) form a flat, non-transitive graph so privileges never bleed across boundaries:

| Role | Default Principal(s) | Capabilities | Key Guardrails |
|---|---|---|---|
| `evolver` | `rsi-evolver`, `rsi-evolver-*` | Read/write target repo & candidates, read-only Knowledge access, read workspace private config, controlled build/test shell, approved model APIs | Read-only Knowledge access (cannot modify, move, or delete Knowledge); cannot read or modify frozen harness (`res:rsi-harness-frozen`), host secrets, or delivery; cannot self-endorse; outbound egress blocked whenever confidential taint is active |
| `sub-evolver` | `rsi-sub-evolver`, `rsi-sub-*` | Same baseline workspace scope as `evolver` | `require_delegation = true`; requires a valid chained-HMAC Delegation Permit; bounded to intersected scopes and depth `<= 3` |
| `harness-evaluator` | `rsi-evaluator` | Direct-role read access to target, candidates, frozen harness, and knowledge; `operation:review_status`; `taint:endorse` for `untrusted:rsi` | Preserves all confidentiality labels (`C_after == C_before`); requires clean kernel provenance (`requester != approver`) |
| `promoter` | `rsi-promoter` | Read cleared candidates; write delivery and knowledge | Hard `forbid` gate blocks reading or promoting any candidate carrying `res_integ`, `res_conf`, or tainted payload |
| `rsi-redactor` | `rsi-redactor` | Direct-role candidate inspection; `operation:review_status`; `taint:declassify` for `secret:rsi` / `secret:env` | Requires clean provenance and explicit declassification to empty confidentiality set |

## Quick Start

Install the plugin package, initialize the workspace policy pack and role keys with `grimsel rsi init`, and load the generated `0600` environment file:

```bash
pip install ./plugins/inferrsi

grimsel rsi init --workspace rsi-prod
source ~/.grimsel/rsi/rsi-prod/rsi.env
```

`rsi.env` exports `GRIMSEL_URL`, `GRIMSEL_PDP_URL`, `GRIMSEL_WORKSPACE_ID`, `GRIMSEL_GROUP_ID`, the five scoped role keys (`GRIMSEL_EVOLVER_KEY`, `GRIMSEL_SUB_EVOLVER_KEY`, `GRIMSEL_EVALUATOR_KEY`, `GRIMSEL_PROMOTER_KEY`, `GRIMSEL_REDACTOR_KEY`), `GRIMSEL_INFERRSI_TEMPLATE_DIR`, and the InferRSI plugin hooks. Custom runtime directories can also be supplied via `GRIMSEL_RSI_TARGET_DIR`, `GRIMSEL_RSI_KNOWLEDGE_DIR`, and `GRIMSEL_RSI_CANDIDATES_DIR`.

Administrator credentials (`GRIMSEL_ADMIN_KEY`) are intentionally kept out of `rsi.env` and must be provided separately only for administrative operations such as `on_session_end`.

## Integration Options

### 1. Confinement Backend (`inferrsi.confinement_backends`)

The package registers the standard entry point:

```toml
[project.entry-points."inferrsi.confinement_backends"]
grimsel-box = "grimsel_inferrsi.backend:GrimselBoxBackend"
```

`GrimselBoxBackend` (and the `grimsel-inferrsi-run` CLI wrapper):

- Renders an atomic `0600` runtime `box.toml` with Box state strictly outside both the workspace and config directory from [`templates/box.rsi.toml`](templates/box.rsi.toml), resolving the workload command's canonical non-symlink executable path dynamically into `[agent.filesystem].exec`.
- Passes the workload command once inside `[agent].command` (never duplicating trailing arguments on the `strands-box` CLI).
- Resolves configuration with `rsi.env` parity: explicit CLI arguments take precedence, then `GRIMSEL_WORKSPACE_ID` / `GRIMSEL_GROUP_ID`, `GRIMSEL_URL` / `GRIMSEL_PDP_URL`, `GRIMSEL_RSI_*_DIR`, and role-specific keys (`GRIMSEL_EVOLVER_KEY` for `evolver`, `GRIMSEL_SUB_EVOLVER_KEY` for `sub-evolver`).
- Strips all credential variables (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GRIMSEL_*_KEY`, `DBOX_*_TOKEN`, and all role/admin keys) from `[agent.env]` and strips all admin and unrelated role keys from the `strands-box` child environment, injecting real LLM credentials exclusively at the `[egress.*]` boundary via phantom tokens.
- Automatically issues and revokes an ephemeral Agent Key using `GRIMSEL_ADMIN_KEY` only when no explicit scoped token (`GRIMSEL_SCOPED_TOKEN`) or matching role key is present.
- Fails closed if a `sub-evolver` session is launched without a `Delegation Permit`.

Example CLI usage (after `source ~/.grimsel/rsi/rsi-prod/rsi.env`):

```bash
export OPENAI_API_KEY="<provider-api-key>"

# Uses GRIMSEL_WORKSPACE_ID ("rsi-prod") and GRIMSEL_EVOLVER_KEY from rsi.env
grimsel-inferrsi-run \
  --role evolver \
  --workspace /workspace \
  --task-id rsi-session-01 \
  -- python3 optimize_kernel.py
```

For delegated sub-sessions (uses `GRIMSEL_SUB_EVOLVER_KEY` from `rsi.env` plus a Delegation Permit):

```bash
grimsel-inferrsi-run \
  --role sub-evolver \
  --workspace /workspace \
  --task-id rsi-session-01 \
  --delegation-permit "$GRIMSEL_DELEGATION_TOKEN" \
  -- python3 tune_tile.py
```

### 2. Lifecycle Hook (`grimsel-inferrsi-hook`)

`grimsel-inferrsi-hook` reads a JSON payload from stdin (or `--input <file>`), calls `dbox-server`, writes structured JSON to stdout, and exits with deterministic fail-closed status codes:

| Exit Code | Meaning |
|---|---|
| `0` | Allowed / phase completed |
| `2` | Policy denied, TOCTOU digest mismatch, symlink escape, or transition forbidden |
| `3` | Invalid JSON input, missing required field, or missing credential environment variable |
| `4` | `dbox-server` unreachable, timed out, poisoned, or returning 5xx (fail-closed) |

Host-to-sandbox path mapping: when `workspace_root` is provided in the JSON payload, the hook verifies that `artifact_path` stays strictly inside `workspace_root` with no symlink traversal and maps its relative path under `sandbox_root` (default `/workspace`) unless an explicit `sandbox_path` is supplied.

Supported lifecycle phases:

- `after_start`: Verifies `GET /v1/health` (`status == "ok"`, `poisoned == false`) and records the active `model_hash`.
- `after_round`: Computes the live SHA-256 of a candidate artifact (rejecting symlinks and traversal) and optionally summarizes `GET /v1/audit/decisions`.
- `after_final_retest`: Withholds endorsement when `verdict != "PASS"`. On `verdict == "PASS"`, re-hashes the on-disk file via `O_NOFOLLOW`, verifies consistency against any supplied `content_sha256`, and calls `POST /v1/taint/endorse` using `GRIMSEL_EVALUATOR_KEY` to remove `untrusted:rsi:candidate` bound to `(object_id, content_sha256)`.
- `before_promote`: Re-hashes the on-disk candidate file (rejecting TOCTOU drift or symlinks), evaluates `POST /v1/decide` for `fs:read` (carrying `file_meta` + live `file_content_sha256`) and `fs:write` on `promote_target_path` using `GRIMSEL_PROMOTER_KEY`, and blocks promotion unless both decisions return `allow`.
- `on_session_end`: Closes task IDs via `POST /v1/task/{task_id}/close` and revokes ephemeral session keys via `POST /v1/keys/{key_id}/revoke`. Requires `GRIMSEL_ADMIN_KEY` (or `DBOX_ADMIN_TOKEN`), supplied separately from `rsi.env`.

Example hook invocations (after `source ~/.grimsel/rsi/rsi-prod/rsi.env`):

```bash
# Endorse passing candidate after independent final retest (uses GRIMSEL_EVALUATOR_KEY)
printf '%s\n' '{
  "phase": "after_final_retest",
  "workspace_id": "rsi-prod",
  "verdict": "PASS",
  "artifact_path": "/workspace/candidates/patch.diff",
  "workspace_root": "/workspace",
  "requester": "rsi-evolver"
}' | grimsel-inferrsi-hook

# Gate promotion before writing to delivery or knowledge (uses GRIMSEL_PROMOTER_KEY)
printf '%s\n' '{
  "phase": "before_promote",
  "workspace_id": "rsi-prod",
  "artifact_path": "/workspace/candidates/patch.diff",
  "workspace_root": "/workspace",
  "promote_target_path": "/workspace/delivery/patch.diff"
}' | grimsel-inferrsi-hook

# Close task and revoke ephemeral session keys (requires separate GRIMSEL_ADMIN_KEY)
printf '%s\n' '{
  "phase": "on_session_end",
  "workspace_id": "rsi-prod",
  "task_id": "rsi-session-01",
  "key_ids": ["key-ephemeral-1"]
}' | GRIMSEL_ADMIN_KEY="$GRIMSEL_ADMIN_KEY" grimsel-inferrsi-hook
```

## Policy Pack Templates

The `templates/` directory is the single source of truth shared by this package (also bundled inside the built wheel) and CLI tooling:

- `templates/registry.toml` (Global Registry)
- `templates/policies/00-rsi-guardrails.dw`
- `templates/policies/10-role-evolver.dw`
- `templates/policies/11-role-evaluator.dw`
- `templates/policies/12-role-promoter.dw`
- `templates/box.rsi.toml`

## Testing & Formal Verification

1. Build `dbox-server` from the repository root:

```bash
cargo build -p dbox-server
```

2. Run the full Python test suite in a subshell (16 unit tests plus 10 end-to-end tests: 7 live `dbox-server` attack/defense and ephemeral-key scenarios in `test_e2e_attacks.py` and 3 real `strands-box` execution and standalone wheel-packaging tests in `test_real_box_e2e.py`):

```bash
(cd plugins/inferrsi && pytest -v)
```

3. Run formal static verification with `grimsel-analyzer` from the repository root:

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

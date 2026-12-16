# Grimsel Benchmark & Artifact Evaluation (`bench/`)

English | [简体中文](README_zh.md)

This directory provides the reproducible evaluation, security scoring, and figure/table rendering suite for **Grimsel**, built with the Python 3 standard library (zero third-party `pip` dependencies) and Rust benchmark drivers. It compares Grimsel against local and upstream **Dogwood** (`=1.2.0`) baselines.

## Prerequisites

- **Python 3.10+** (standard library only)
- **Rust toolchain** (`cargo +1.98.1` / `rustc 1.98.1`) with sibling checkout `../grimsel-box`
- **Optional LAN / live-LLM configuration** (only for `--profile lan-live`):
  - Set `DBOX_LAN_CONFIG=/path/to/lan-cluster.json`, or set `DBOX_PDP_HOST` (or `DBOX_PDP_URL`) and `DBOX_PEP_HOSTS`
  - Optional TLS/mTLS: `DBOX_TLS_CA`, `DBOX_TLS_CERT`, `DBOX_TLS_KEY`
  - Optional live LLM: `DBOX_LLM_BASE_URL`, `DBOX_LLM_MODEL`, `DBOX_LLM_API_KEY` (or `OPENAI_API_KEY` / `ANTHROPIC_API_KEY`)

## Running Evaluations

Run all commands from the `grimsel/` repository root:

### Core Control-Plane Suite (`bench/ae.sh`)

```bash
# Quick smoke check
bash bench/ae.sh smoke --seed 17 --out runs/smoke-17

# Full offline evaluation + scoring + figure/table rendering
bash bench/ae.sh paper --seed 17 --profile offline --out runs/core-eval-seed17

# Cross-host LAN and live-LLM evaluation (requires env vars above)
bash bench/ae.sh paper --seed 17 --profile lan-live --out runs/lan-17

# Re-score and re-render figures/tables from saved run data
bash bench/ae.sh render --input runs/core-eval-seed17
```

Standalone scoring and rendering:

```bash
python3 bench/check.py --input runs/<id> --strict
python3 bench/render.py --input runs/<id> --full
```

### Delegation & Cross-Agent IFC Suite (`bench/ae_ifc.sh`)

```bash
# Quick IFC smoke check
bash bench/ae_ifc.sh smoke --seed 17 --out runs/smoke-ifc-17

# Full offline IFC & delegation evaluation
bash bench/ae_ifc.sh paper --seed 17 --profile offline --out runs/ifc-eval-seed17
```

Extended IFC sweeps and standalone checks/renders:

```bash
python3 bench/run_ifc_ext.py --seed 17 --out runs/ifc-extended-seed17
python3 bench/check_ifc.py --input runs/ifc-eval-seed17 --strict
python3 bench/render_ifc.py --input runs/ifc-eval-seed17
```

For the local standalone baseline adapter (`strands-box-policy` with upstream Dogwood 1.2.0), see [local-baseline/README.md](local-baseline/README.md).

## Output Structure (`runs/<id>/`)

Each run writes self-contained reproducible outputs under `runs/<id>/`:

- `manifest.json`: `grimsel` source digest, `grimsel-box` Git commit, pinned upstream `dogwood` crate version, toolchain/OS info, `seed`, and `profile`.
- `*.jsonl`: Raw scenario, latency, throughput, recovery, fault, and workflow measurements.
- `checks.json` & `summary.csv`: Independent scoring results and aggregated metrics.
- `tables/` & `figures/`: Rendered Markdown/LaTeX tables and vector SVG plots.
- `PAPER_*RESULTS.md`: Generated evaluation summary report with reproduction commands.

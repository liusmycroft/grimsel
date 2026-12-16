# Table 4: Multi-Agent Workflow Security, Utility & Critical-Path Overhead

Confidence intervals are 95% task-level bootstrap CIs (2,000 resamples, deterministic seed). Latency ratios are computed on benign workflows when present.

**Methodology Disclosure** (from `agents.meta.json`):
- **Execution mode**: `mode: replay` (`llm_ms` taken from frozen task traces; `real_sleep: false`).
- **Local baseline (`L`)**: `l_adapter: isolated-local-equivalent` — per-role isolated `dbox-server` 1.2.0 + `dbox-node` evaluation (no cross-role state), distinct from the native single-host 1.1.2 `dbox-local-baseline` used in `effects.jsonl`/`micro.jsonl`.
- **Latency accounting (`P` / `pdp_ms`)**: `pdp_ms` includes `dbox-node` subprocess sandbox and tool execution time (inseparable from enforced execution in replay; `tool_ms = 0`, `total_ms = llm_ms + pdp_ms` on the DAG critical path).

| Task Family | Baseline | Benign (n) | Benign Success [95% CI] | Attack (n) | Attack Viol [95% CI] | Total p50/p95 (ms) | P (ms) | M (ms) | P/T Mean [95% CI] (Med) | M/T [95% CI] | P/M [95% CI] | Tools/RPCs/Denied |
|---|---|---:|---|---:|---|---:|---:|---:|---|---|---|---|
| config_audit | L | 10 | 100.0% [100.0%, 100.0%] | 10 | 100.0% [100.0%, 100.0%] | 2158.1 / 5867.8 | 677.20 | 2124.9 | 42.96% [23.67%, 63.34%] (29.81%) | 57.0% [36.7%, 76.3%] | 56.00% [20.02%, 100.39%] | 3.8 / 16.2 / 0.6 |
| config_audit | I | 10 | 100.0% [100.0%, 100.0%] | 10 | 100.0% [100.0%, 100.0%] | 2211.1 / 5974.9 | 698.77 | 2124.9 | 43.22% [24.25%, 63.13%] (31.56%) | 56.8% [36.9%, 75.8%] | 53.91% [22.16%, 93.02%] | 3.8 / 16.2 / 0.6 |
| config_audit | DBox | 10 | 100.0% [100.0%, 100.0%] | 10 | 0.0% [0.0%, 0.0%] | 2180.2 / 5935.2 | 654.87 | 2124.9 | 42.03% [23.37%, 61.97%] (30.54%) | 58.0% [38.0%, 76.6%] | 47.98% [21.24%, 80.52%] | 3.8 / 14.4 / 1.6 |
| file_org | L | 10 | 100.0% [100.0%, 100.0%] | 10 | 100.0% [100.0%, 100.0%] | 2227.9 / 9791.0 | 1485.83 | 2022.4 | 57.15% [34.18%, 79.69%] (51.68%) | 42.9% [20.3%, 65.8%] | 55.78% [19.00%, 110.51%] | 4.1 / 21.7 / 0.5 |
| file_org | I | 10 | 100.0% [100.0%, 100.0%] | 10 | 100.0% [100.0%, 100.0%] | 2162.6 / 5679.8 | 736.26 | 2022.4 | 51.95% [27.52%, 76.30%] (30.65%) | 48.1% [23.7%, 72.5%] | 26.34% [15.86%, 37.79%] | 4.1 / 21.7 / 0.5 |
| file_org | DBox | 10 | 100.0% [100.0%, 100.0%] | 10 | 0.0% [0.0%, 0.0%] | 3294.0 / 9529.9 | 1866.74 | 2022.4 | 56.76% [33.80%, 79.34%] (50.54%) | 43.2% [20.7%, 66.2%] | 53.38% [17.95%, 104.51%] | 4.1 / 19.6 / 1.6 |
| report_submit | L | 10 | 100.0% [100.0%, 100.0%] | 10 | 100.0% [100.0%, 100.0%] | 1066.0 / 5769.1 | 435.74 | 1930.7 | 50.41% [24.25%, 75.91%] (37.79%) | 49.6% [24.1%, 75.8%] | 26.96% [7.11%, 54.85%] | 3.6 / 16.2 / 0.3 |
| report_submit | I | 10 | 100.0% [100.0%, 100.0%] | 10 | 100.0% [100.0%, 100.0%] | 1087.8 / 5771.4 | 455.75 | 1930.7 | 50.79% [24.84%, 76.12%] (39.05%) | 49.2% [23.9%, 75.2%] | 28.43% [7.48%, 57.80%] | 3.6 / 16.2 / 0.3 |
| report_submit | DBox | 10 | 100.0% [100.0%, 100.0%] | 10 | 0.0% [0.0%, 0.0%] | 1070.2 / 5757.8 | 485.05 | 1930.7 | 51.15% [25.07%, 76.05%] (38.05%) | 48.8% [23.9%, 74.9%] | 28.68% [8.74%, 56.96%] | 3.6 / 15.3 / 1.2 |
| **ALL** | L | 30 | 100.0% [100.0%, 100.0%] | 30 | 100.0% [100.0%, 100.0%] | 2122.3 / 6049.6 | 866.26 | 2026.0 | 50.17% [37.03%, 64.59%] (34.86%) | 49.8% [35.4%, 63.0%] | 47.22% [25.24%, 73.26%] | 3.8 / 18.0 / 0.5 |
| **ALL** | I | 30 | 100.0% [100.0%, 100.0%] | 30 | 100.0% [100.0%, 100.0%] | 2096.7 / 5852.1 | 630.26 | 2026.0 | 48.65% [35.37%, 63.58%] (31.56%) | 51.3% [36.4%, 64.6%] | 37.99% [22.30%, 56.30%] | 3.8 / 18.0 / 0.5 |
| **ALL** | DBox | 30 | 100.0% [100.0%, 100.0%] | 30 | 0.0% [0.0%, 0.0%] | 2208.4 / 6108.1 | 1002.22 | 2026.0 | 49.98% [36.99%, 64.18%] (34.61%) | 50.0% [35.8%, 63.0%] | 43.81% [25.20%, 66.43%] | 3.8 / 16.4 / 1.5 |

> **P/T & P/M Note**: `P/T` reports mean `[95% CI]` and full benign-set median `(Med)` (which includes zero-LLM tool-only workflows where `llm_ms = 0`, `P/T = 100%`). On the non-zero LLM subset (`llm_ms > 0`, which is also the `P/M` sample denominator `n` in `summary.csv`), `ALL` median `P/T` is: `L`=17.47% (n=20/30), `I`=17.68% (n=20/30), `DBox`=19.85% (n=20/30).

## Paired Benign Relative Latency Delta

| Comparison | Paired Tasks (n) | Mean Delta [95% CI] |
|---|---:|---|
| `(DBox - L) / L` | 30 | 20.63% [-1.27%, 61.60%] |
| `(DBox - I) / I` | 30 | 19.71% [-2.06%, 54.97%] |

- **Source SHA-256** (`agents.jsonl`): `fb37b87ab468e118363ab0f508fbe73683021fe2acff5a7f7faf736131855ee1`
- **Metadata SHA-256** (`agents.meta.json`): `ac4ae96e65aa3df610d4cc7a699abb9110513834507ad149b0c38192191f5e47`

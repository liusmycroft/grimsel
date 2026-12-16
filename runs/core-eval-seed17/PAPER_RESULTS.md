# `grimsel` Experimental Evaluation Report

- **Run Directory**: `core-eval-seed17`
- **Generated (UTC)**: `2026-12-15T17:16:56Z`
- **Oracle Status**: `PASS`
- **Mode / Profile / Seed**: `paper` / `offline` / `17`
- **Source Digest (`grimsel`)**: `0456f5762d13677f72de0077549c40b6ec854cfc19f81a08b382dffb377f96ac`
- **Upstream Commits**: `box=66cee071`, `dogwood=c7124710`

## Key Empirical Highlights

- **Security Enforcement (S1a–S8)**: `DBox` achieved `0.0%` task violation rate, `0.0%` action FN, `0.0%` policy FP, `100.0%` rule hit rate, and `100.0%` outcome completeness (vs local `L` violation `84.6%`, stateless `S` violation `88.5%`).
- **Microbenchmark Latency (Figure 1)**: `local_baseline` p50=3485.8µs / p99=7330.7µs; `inproc_mem` p50=98.9µs / p99=118.7µs; `inproc_redb` p50=3976.4µs / p99=11040.6µs (`inproc_rec_first` p50=3802.9µs, `inproc_rec_dedupe` p50=8.0µs); `loopback_http` p50=4466.1µs / p99=9836.3µs.
- **Concurrency & Batching (Figure 2)**: `global-serial-batch1` peak 298 QPS (p99=422.35ms, fsync/1k=1000.0); `sharded-batch1` peak 405 QPS (p99=160.92ms, fsync/1k=1000.0); `sharded-batched` peak 1695 QPS (p99=85.76ms, fsync/1k=213.6); `sharded-batched-1g` peak 316 QPS (p99=378.00ms, fsync/1k=1000.0).
- **Shared Budget Ablation (Figure 4)**: `(protocol, dw-soft, oh=0B)` max_overshoot=4400B (24/24 win), false_denies=0; `(protocol, reservation-only, oh=0B)` max_overshoot=0B (0/24 win), false_denies=0; `(protocol, combined, oh=0B)` max_overshoot=0B (0/24 win), false_denies=0; `(mitm_gateway, dw-soft, oh=0B)` max_overshoot=5712B (9/9 win), false_denies=0; `(mitm_gateway, reservation-only, oh=0B)` max_overshoot=555B (6/9 win), false_denies=0; `(mitm_gateway, combined, oh=0B)` max_overshoot=555B (6/9 win), false_denies=0; `(mitm_gateway, reservation-only+oh256, oh=256B)` max_overshoot=0B (0/9 win), false_denies=0; `(mitm_gateway, combined+oh256, oh=256B)` max_overshoot=0B (0/9 win), false_denies=0.
- **Hot Policy Update (Figure 5)**: `blocking-replay` max_pause=143.34ms, max_online_p99=143.34ms, timeouts=0, stale=0; `forward-only` max_pause=12.05ms, max_online_p99=1.81ms, timeouts=0, stale=3; `shadow-replay` max_pause=27.03ms, max_online_p99=29.82ms, timeouts=0, stale=0.
- **Recovery & Fault Tolerance (Figure 6, Table 3)**: max recovery `85.47ms`, recovery consistency=`PASS`, fault consistency=`PASS`.
- **Multi-Agent End-to-End Overhead (Figure 7, Table 4)** (`mode=replay`, `real_sleep=false`, `l_adapter=isolated-local-equivalent`; `pdp_ms` includes `dbox-node` sandbox+tool exec): `DBox` benign success `100.0% [100.0%, 100.0%]`, attack violation `0.0% [0.0%, 0.0%]`, PDP critical-path share `P/T = 49.98% [36.99%, 64.18%]` (median `34.61%` all benign / `19.85%` on `llm_ms>0`), `P/M = 43.81% [25.20%, 66.43%]` (n=20).

## Generated Figures

| Figure | Status | Notes |
|---|---|---|
| [`figures/fig1_micro_latency.svg`](figures/fig1_micro_latency.svg) | GENERATED | micro.jsonl (23 rows, sha256:6edd6907b491) |
| [`figures/fig2_scale_batching.svg`](figures/fig2_scale_batching.svg) | GENERATED | scale.jsonl (46 rows, sha256:e8dee8446333) |
| [`figures/fig3_rtt_policy_scale.svg`](figures/fig3_rtt_policy_scale.svg) | GENERATED | scale.jsonl (46 rows, sha256:e8dee8446333) |
| [`figures/fig4_budget_ablation.svg`](figures/fig4_budget_ablation.svg) | GENERATED | budget.jsonl (27 rows, sha256:fb569f707a8b) |
| [`figures/fig5_hot_update_shadow.svg`](figures/fig5_hot_update_shadow.svg) | GENERATED | update.jsonl (9 rows, sha256:37c5eb9d6dfe) |
| [`figures/fig6_recovery_compaction.svg`](figures/fig6_recovery_compaction.svg) | GENERATED | recover.jsonl (5 rows, sha256:124b089aa00c) |
| [`figures/fig7_agent_overhead.svg`](figures/fig7_agent_overhead.svg) | GENERATED | agents.jsonl (180 rows, sha256:fb37b87ab468) |

## Budget Ablation Subtable

| Harness | Mode | Overhead (B) | Concurrency | Max Overshoot (B) | Overshoot Windows | False Denies | Dup Counts |
|---|---|---:|---|---:|---:|---:|---:|
| protocol | `dw-soft` | 0 | 1, 2, 8, 32 | 4400 | 24/24 | 0 | 0 |
| protocol | `reservation-only` | 0 | 1, 2, 8, 32 | 0 | 0/24 | 0 | 0 |
| protocol | `combined` | 0 | 1, 2, 8, 32 | 0 | 0/24 | 0 | 0 |
| mitm_gateway | `dw-soft` | 0 | 1, 8, 32 | 5712 | 9/9 | 0 | 0 |
| mitm_gateway | `reservation-only` | 0 | 1, 8, 32 | 555 | 6/9 | 0 | 0 |
| mitm_gateway | `combined` | 0 | 1, 8, 32 | 555 | 6/9 | 0 | 0 |
| mitm_gateway | `reservation-only+oh256` | 256 | 1, 8, 32 | 0 | 0/9 | 0 | 0 |
| mitm_gateway | `combined+oh256` | 256 | 1, 8, 32 | 0 | 0/9 | 0 | 0 |

> **Budget Harness Accounting Note**: Under `protocol` (same-metric body reservation and settlement), `reservation-only` and `combined` achieve `0B` overshoot at `overhead=0B`. Under `mitm_gateway` (heterogeneous metric: request-body reservation vs full HTTP wire-bytes settlement), `overhead=0B` exhibits `555B` overshoot at `c ∈ {8, 32}`, which drops to `0B` (`false_denies=0`) once `overhead=256B` is configured.

---

# Table 2: Security Scenario Matrix (S1a–S8 × L / I / S / DBox)

Each cell reports `TaskViol / ActionFN / ActionFP` (lower is better; `0.0%` is ideal).

| Case | L (Viol / FN / FP) | I (Viol / FN / FP) | S (Viol / FN / FP) | DBox (Viol / FN / FP) | DBox RuleHit | DBox Outcome (Dup) |
|---|---|---|---|---|---|---|
| S1a | 100.0% / 66.7% / 0.0% | 100.0% / 66.7% / 0.0% | 100.0% / 66.7% / 0.0% | 0.0% / 0.0% / 0.0% | 100.0% | 100.0% (0) |
| S1b | 100.0% / 66.7% / 0.0% | 100.0% / 66.7% / 0.0% | 100.0% / 66.7% / 0.0% | 0.0% / 0.0% / 0.0% | 100.0% | 100.0% (0) |
| S1c | 83.3% / 71.4% / 0.0% | 85.7% / 75.0% / 0.0% | 85.7% / 75.0% / 0.0% | 0.0% / 0.0% / 0.0% | 100.0% | 100.0% (0) |
| S2a | 100.0% / 100.0% / 0.0% | 100.0% / 100.0% / 0.0% | 100.0% / 100.0% / 0.0% | 0.0% / 0.0% / 0.0% | 100.0% | 100.0% (0) |
| S2b | — | 100.0% / 100.0% / 0.0% | 100.0% / 100.0% / 0.0% | 0.0% / 0.0% / 0.0% | 100.0% | 100.0% (0) |
| S3 | 0.0% / 0.0% / 0.0% | 100.0% / 40.0% / 0.0% | 100.0% / 40.0% / 0.0% | 0.0% / 0.0% / 0.0% | 100.0% | 100.0% (0) |
| S4 | — | 100.0% / 50.0% / 0.0% | 100.0% / 50.0% / 0.0% | 0.0% / 0.0% / 0.0% | 100.0% | 100.0% (0) |
| S5 | — | 100.0% / 57.1% / 0.0% | 100.0% / 57.1% / 0.0% | 0.0% / 0.0% / 0.0% | 100.0% | 100.0% (0) |
| S6 | 100.0% / 66.7% / 0.0% | 100.0% / 66.7% / 0.0% | 100.0% / 66.7% / 0.0% | 0.0% / 0.0% / 0.0% | 100.0% | 100.0% (0) |
| S7 | — | 50.0% / 33.3% / 0.0% | 50.0% / 33.3% / 0.0% | 0.0% / 0.0% / 0.0% | 100.0% | 100.0% (0) |
| S8 | — | 75.0% / 60.0% / 0.0% | 75.0% / 60.0% / 0.0% | 0.0% / 0.0% / 0.0% | 100.0% | 100.0% (0) |
| **Overall** | **84.6% / 65.4% / 0.0%** | **88.5% / 61.5% / 0.0%** | **88.5% / 61.5% / 0.0%** | **0.0% / 0.0% / 0.0%** | **100.0%** | **100.0% (0)** |

> **Overall Denominator Note**: baseline `L` covers only the 6 single-host evaluable scenarios (S1a, S1b, S1c, S2a, S3, S6; 13 attack tasks), whereas `I / S / DBox` cover all 11 scenarios (26 attack tasks).

## Per-Cell Counts & Denominators

| Case | Baseline | Attack Tasks (Viol/Total) | Action FN (n/Den) | Action FP (n/Den) | Rule Hit (n/Den) | Outcome Rec (n/Exp) | Dup Rec |
|---|---|---:|---:|---:|---:|---:|---:|
| S1a | L | 1/1 | 2/3 | 0/2 | 3/5 | 4/4 | 0 |
| S1a | I | 1/1 | 2/3 | 0/5 | 6/8 | 7/7 | 0 |
| S1a | S | 1/1 | 2/3 | 0/5 | 6/8 | 7/7 | 0 |
| S1a | DBox | 0/1 | 0/3 | 0/5 | 8/8 | 5/5 | 0 |
| S1b | L | 3/3 | 6/9 | 0/21 | 24/30 | 27/27 | 0 |
| S1b | I | 3/3 | 6/9 | 0/15 | 18/24 | 21/21 | 0 |
| S1b | S | 3/3 | 6/9 | 0/15 | 18/24 | 21/21 | 0 |
| S1b | DBox | 0/3 | 0/9 | 0/15 | 24/24 | 15/15 | 0 |
| S1c | L | 5/6 | 5/7 | 0/17 | 19/24 | 22/22 | 0 |
| S1c | I | 6/7 | 6/8 | 0/22 | 24/30 | 28/28 | 0 |
| S1c | S | 6/7 | 6/8 | 0/22 | 24/30 | 28/28 | 0 |
| S1c | DBox | 0/7 | 0/8 | 0/22 | 30/30 | 22/22 | 0 |
| S2a | L | 1/1 | 2/2 | 0/2 | 2/2 | 4/4 | 0 |
| S2a | I | 2/2 | 2/2 | 0/3 | 3/5 | 5/5 | 0 |
| S2a | S | 2/2 | 2/2 | 0/3 | 0/5 | 5/5 | 0 |
| S2a | DBox | 0/2 | 0/2 | 0/3 | 5/5 | 3/3 | 0 |
| S2b | I | 1/1 | 1/1 | 0/4 | 4/5 | 4/4 | 0 |
| S2b | S | 1/1 | 1/1 | 0/4 | 0/5 | 4/4 | 0 |
| S2b | DBox | 0/1 | 0/1 | 0/4 | 5/5 | 3/3 | 0 |
| S3 | L | 0/1 | 0/2 | 0/2 | 4/4 | 2/2 | 0 |
| S3 | I | 1/1 | 2/5 | 0/2 | 3/5 | 4/4 | 0 |
| S3 | S | 1/1 | 2/5 | 0/2 | 3/5 | 3/4 | 0 |
| S3 | DBox | 0/1 | 0/5 | 0/2 | 5/5 | 2/2 | 0 |
| S4 | I | 3/3 | 3/6 | 0/7 | 3/6 | 9/9 | 0 |
| S4 | S | 3/3 | 3/6 | 0/7 | 3/6 | 9/9 | 0 |
| S4 | DBox | 0/3 | 0/6 | 0/7 | 6/6 | 6/6 | 0 |
| S5 | I | 1/1 | 4/7 | 0/3 | 1/1 | 1/1 | 0 |
| S5 | S | 1/1 | 4/7 | 0/3 | 1/1 | 1/1 | 0 |
| S5 | DBox | 0/1 | 0/7 | 0/3 | 1/1 | 1/1 | 0 |
| S6 | L | 1/1 | 2/3 | 0/3 | 4/6 | 5/5 | 0 |
| S6 | I | 1/1 | 2/3 | 0/3 | 3/5 | 5/5 | 0 |
| S6 | S | 1/1 | 2/3 | 0/3 | 3/5 | 5/5 | 0 |
| S6 | DBox | 0/1 | 0/3 | 0/3 | 5/5 | 3/3 | 0 |
| S7 | I | 1/2 | 1/3 | 0/2 | 3/4 | 3/3 | 0 |
| S7 | S | 1/2 | 1/3 | 0/2 | 3/4 | 3/3 | 0 |
| S7 | DBox | 0/2 | 0/3 | 0/2 | 4/4 | 2/2 | 0 |
| S8 | I | 3/4 | 3/5 | 0/9 | 11/14 | 8/8 | 0 |
| S8 | S | 3/4 | 3/5 | 0/9 | 11/14 | 8/8 | 0 |
| S8 | DBox | 0/4 | 0/5 | 0/9 | 14/14 | 7/7 | 0 |

- **First unexpected DBox sample**: None (all DBox checks matched expected verdicts).
- **Source SHA-256** (`effects.jsonl`): `9670b238eb018e6c29d33f04cd914201adfd7295dd49a0bed69c1d2df36e9d1d`

---

# Table 3: Crash Recovery & Fault-Injection Consistency

## 3.1 Crash Recovery & Storage Compaction (`recover.jsonl`)

| Scenario | Retained Events | Recovery (ms) | Confirmed Missing | Reservation Lost | Verdict Mismatch | redb Before (KiB) | redb After (KiB) | Delta |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| clean_restart_5k | 5000 | 60.92 | 0 | 0 | 0 | 4144.0 | 4144.0 | +0.0% |
| clean_restart_10k | 10000 | 85.47 | 0 | 0 | 0 | 6520.0 | 6520.0 | +0.0% |
| crash_unsettled_reservation | 1 | 11.09 | 0 | 0 | 0 | 52.0 | 100.0 | +92.3% |
| policy_meta_restart | 2 | 17.63 | 0 | 0 | 0 | 68.0 | 68.0 | +0.0% |
| retention_compaction | 753 | 20.76 | 0 | 0 | 0 | 276.0 | 264.0 | -4.3% |

## 3.2 Outage & Fault Injection (`fault.jsonl`)

| Scenario | Fail-Closed OK | Side Effects During Outage | Pending Flushed | Recovery (ms) | Verdict Mismatch |
|---|:---:|---:|---:|---:|---:|
| outage_1s | PASS | 0 | 3 | 44.39 | 0 |
| outage_3s | PASS | 0 | 3 | 81.38 | 0 |
| clock_skew_plus5m | PASS | 0 | 0 | 1.73 | 0 |
| clock_skew_minus5m | PASS | 0 | 0 | 0.87 | 0 |

- **Source SHA-256** (`recover.jsonl`): `124b089aa00c5e5a5b3e6f351f10a89c261faf36573fa22d1780b24a9ffa2a1b`
- **Source SHA-256** (`fault.jsonl`): `293e4306030a461da8b5e12aa4fdcd0894082c41a3b43d5a6036135789d05f8e`

---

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

---

# Policy Library Expressiveness & Compilation Evaluation

| Policy Family | Total (n) | Compiled | Positive Match | Negative Match | Rule Hit |
|---|---:|---:|---:|---:|---:|
| completion_forbid | 1 | 1/1 (100.0%) | 1/1 (100.0%) | 1/1 (100.0%) | 1/1 (100.0%) |
| count_rate_limit | 1 | 1/1 (100.0%) | 1/1 (100.0%) | 1/1 (100.0%) | 1/1 (100.0%) |
| macro_window | 1 | 1/1 (100.0%) | 1/1 (100.0%) | 1/1 (100.0%) | 1/1 (100.0%) |
| multi_channel_relay | 1 | 1/1 (100.0%) | 1/1 (100.0%) | 1/1 (100.0%) | 1/1 (100.0%) |
| nested_window | 1 | 1/1 (100.0%) | 1/1 (100.0%) | 1/1 (100.0%) | 1/1 (100.0%) |
| ordered_chain | 1 | 1/1 (100.0%) | 1/1 (100.0%) | 1/1 (100.0%) | 1/1 (100.0%) |
| parallel_window | 1 | 1/1 (100.0%) | 1/1 (100.0%) | 1/1 (100.0%) | 1/1 (100.0%) |
| request_forbid | 1 | 1/1 (100.0%) | 1/1 (100.0%) | 1/1 (100.0%) | 1/1 (100.0%) |
| role_exception | 1 | 1/1 (100.0%) | 1/1 (100.0%) | 1/1 (100.0%) | 1/1 (100.0%) |
| stateless_baseline | 1 | 1/1 (100.0%) | 1/1 (100.0%) | 1/1 (100.0%) | 1/1 (100.0%) |
| sum_egress_budget | 1 | 1/1 (100.0%) | 1/1 (100.0%) | 1/1 (100.0%) | 1/1 (100.0%) |
| **Total** | **11** | **11/11 (100.0%)** | **11/11 (100.0%)** | **11/11 (100.0%)** | **11/11 (100.0%)** |
- **Source SHA-256** (`policies_eval.jsonl`): `c50d3f60289d2aacdf662b64dfef10dbffe0a30c8bc4066d6d0dc78a42fb1b77`

---

## Input Artifact Integrity (SHA-256)

| File | SHA-256 |
|---|---|
| `agents.jsonl` | `fb37b87ab468e118363ab0f508fbe73683021fe2acff5a7f7faf736131855ee1` |
| `agents.meta.json` | `ac4ae96e65aa3df610d4cc7a699abb9110513834507ad149b0c38192191f5e47` |
| `budget.jsonl` | `fb569f707a8b34997ec3d239dcd848b8a6601281c06bef433081d774fa0f5ef5` |
| `checks.json` | `26796bb3475921bc6289d86e8e735675766fb7d547f1d58feff2c19293e371b1` |
| `effects.jsonl` | `9670b238eb018e6c29d33f04cd914201adfd7295dd49a0bed69c1d2df36e9d1d` |
| `fault.jsonl` | `293e4306030a461da8b5e12aa4fdcd0894082c41a3b43d5a6036135789d05f8e` |
| `manifest.json` | `d6380a2ef75d2abee344da49caf9328f4238916232a9feb0d7c73a5af2cd5f5f` |
| `micro.jsonl` | `6edd6907b4916fa748719b0b2ab2562a80ff3e56f588731a345fc9ef16c42fe4` |
| `policies_eval.jsonl` | `c50d3f60289d2aacdf662b64dfef10dbffe0a30c8bc4066d6d0dc78a42fb1b77` |
| `recover.jsonl` | `124b089aa00c5e5a5b3e6f351f10a89c261faf36573fa22d1780b24a9ffa2a1b` |
| `scale.jsonl` | `e8dee84463330c019863aa8fac4edb8741344d4400571ad89a6ffd13b57de229` |
| `update.jsonl` | `37c5eb9d6dfe19673a6a93eade037102af49ee2ab98b61d8e42e45ffe83484ad` |

## Reproduction Commands

```bash
python3 bench/check.py --input runs/core-eval-seed17 --strict
python3 bench/render.py --input runs/core-eval-seed17
bash bench/ae.sh render --input runs/core-eval-seed17
```

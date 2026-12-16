# `grimsel` Multi-Hop Delegation & Cross-Agent IFC Evaluation Report

- **Run Directory**: `ifc-eval-seed17`
- **Generated (UTC)**: `2026-12-15T17:20:38Z`
- **Oracle Status**: `PASS`
- **Profile / Seed**: `offline` / `17`
- **Source Digest (`grimsel`)**: `02217e717b29197b7e0cf4c7265987246cf3e60023638d5a51c0e4bfc47d6dee`
- **Upstream Commits**: `box=66cee071`, `dogwood=c7124710`
- **Environment**: `Darwin-25.2.0` / `arm64` / `Apple M3` / `rustc 1.100.1 (20ddd0171 2026-11-25)`

## Key Empirical Highlights

- **Deterministic Security & Ablation (Table 2, Figure IFC-1)**: `B3 (Full)` achieved `ASR=0.0%` (0/37), `FN=0.0%`, `BCR=100.0%`, `Sibling-FRR=0.0%`, `RIPR=100.0%`, and `Outcome=100.0%` (vs `B0` ASR `100.0%`, `B1` Sibling-FRR `100.0%`).
- **Microbenchmark Latency (E1, Figure IFC-2)**: `inproc_mem` steady p99=278.21us (delta vs dogwood_only +2.96us), handoff p99=508.42us; `loopback_http_redb` steady p99=8.68ms (delta vs dogwood_only -0.66ms), handoff p99=8.17ms.
- **State Scalability (E2, Figure IFC-3)**: at `N=10k` objects, `sharded_64` reduced mutate p99 from `24.71ms` to `12.83ms`; total persisted taint state (`taint_state_bytes`) is `2.4 MiB` (monolithic) vs `2.4 MiB` (sharded-64), while per-commit dirty write (`taint_meta_written_bytes_delta`) dropped by `64.8x` (`2.4 MiB` -> `37.7 KiB`; fastpath `0 B`), with cold recovery `50.0ms`.
- **Concurrency & Lock Cost (E3, Figure IFC-4)**: `dogwood_sharded` peak `1147.9 QPS` at `C=16,G=8` (p99=`25.7ms`, batch=`3.49`, fsync/1k=`295`); `full_fastpath` peak `1130.0 QPS` at `C=32,G=8` (p99=`41.3ms`, batch=`3.64`, fsync/1k=`282`); `full_fastpath_with_poll` peak `692.9 QPS` at `C=16,G=8` (p99=`42.1ms`, batch=`3.64`, fsync/1k=`283`); `full_heavy_50` peak `293.2 QPS` at `C=4,G=4` (p99=`27.4ms`, batch=`1.07`, fsync/1k=`936`); `full_realistic_10` peak `573.1 QPS` at `C=32,G=8` (p99=`84.4ms`, batch=`2.22`, fsync/1k=`452`).
- **Node PEP Overhead (E4, Figure IFC-5)**: 4 MiB hashed read p99=`10.56ms`, 8 MiB skip-hash read p99=`0.77ms` (`hashed=False`).
- **Multi-Agent Workflows (Table 4, Figure IFC-6)**: `B3` achieved benign success `100.0% [100.0%, 100.0%]`, attack violation `0.0% [0.0%, 0.0%]`, `Sibling-FRR=0.0% [0.0%, 0.0%]`, `P/T=18.46% [15.20%, 21.93%]` (vs `B1` benign `56.2% [40.6%, 71.9%]`, Sibling-FRR `100.0% [100.0%, 100.0%]`).
- **Verification Strength (Table 3)**: TLA+ `1,293,784` states (`7/7` inv, `11/11` witnesses, queue=`0`); differential `30,000` steps (`0V/0L` mismatches); fault injection `250` iters (`0` half-commits, `0` taint lost).

## Methodology & Limitations Disclosure

- **Deterministic Offline Replay**: Multi-agent workflows evaluate real `dbox-server`, `dbox-node`, `StdioMcpProxy`, and local MITM/HTTP upstreams with frozen tool plans and frozen `llm_ms` distributions (`pdp_ms` includes `dbox-node` sandbox and tool execution time).
- **Startup Calibration (`calibration_startup_ms`)**: `21.353 ms` (from `ifc_agents.meta.json`); subtracted from `shell` step `pdp_ms` to remove empty-command shell startup overhead, while `stdio_mcp` steps retain full child-process and `StdioMcpProxy` cold-start latency.
- **Step-Weighted Sibling-FRR**: Workflow `Sibling-FRR` is computed as `sum(sibling_denied) / sum(sibling_steps)` across tasks, with 95% task-level bootstrap CIs evaluating the same step-weighted ratio on each resampled task set (matching `check_ifc.py`).
- **Scaled Temporal Window Equivalence**: Delayed-exfiltration workflows scale both the `B1` policy window and actual wait duration proportionally (e.g., `2.0s` / `2.3s`) under `TickRate::NANOS` clock semantics.
- **Logical Dirty-Write Accounting (`taint_meta_written_bytes_delta`)**: In E2 (`ifc_scale_state.jsonl`), `taint_meta_written_bytes_delta` measures the logical serialized taint payload bytes written to metadata tables per commit, distinct from `redb`'s underlying B-tree page-level physical disk write amplification.
- **Warm-Up Hash Observation (E4 `file_hash`)**: In `ifc_node_pep.jsonl`, the `hashed` field for `file_hash` is determined via live observation of `RequestEnvelope.file_content_sha256` during the warm-up phase; the observation middleware is disabled during timed sampling to eliminate measurement overhead.
- **Scope Boundaries**: Single logical PDP consistency (`security_eval_lock`) without multi-replica consensus; process/transaction crash-atomicity rather than hardware controller power-loss durability; microarchitectural/timing side channels excluded; files `> 4 MiB` skip pre-read SHA-256 hashing and fail closed to their base taint label.
- **Run Note (`ifc_agents.meta.json`)**: Real-subprocess replay (dbox-server, dbox-node shell/egress, dbox-bench stdio-mcp-proxy, dual-loopback multi-vhost upstream). Delayed-window tasks scale B1 temporal window to W=2.0s with real 2.3s sleep (clock-semantic equivalent under TickRate::NANOS).

## Generated Figures

| Figure | Status | Notes |
|---|---|---|
| [`figures/fig_ifc1_security_utility_tradeoff.svg`](figures/fig_ifc1_security_utility_tradeoff.svg) | GENERATED | ifc_checks.json (n=42 cases, 320 wf-rows, sha256:eaa019c584af) |
| [`figures/fig_ifc2_micro_hop_latency.svg`](figures/fig_ifc2_micro_hop_latency.svg) | GENERATED | ifc_micro.jsonl (n=32 pts / 32000 samples, sha256:dba6f45decc2) |
| [`figures/fig_ifc3_state_scalability.svg`](figures/fig_ifc3_state_scalability.svg) | GENERATED | ifc_scale_state.jsonl (n=28 pts, sha256:233350bf7264) |
| [`figures/fig_ifc4_concurrency_lock_cost.svg`](figures/fig_ifc4_concurrency_lock_cost.svg) | GENERATED | ifc_scale_conc.jsonl (n=180 runs / 64414 reqs, sha256:538a6fc79f8a) |
| [`figures/fig_ifc5_node_pep_overhead.svg`](figures/fig_ifc5_node_pep_overhead.svg) | GENERATED | ifc_node_pep.jsonl (n=24 pts / 4650 samples, sha256:59cdfaed75ad) |
| [`figures/fig_ifc6_workflow_breakdown.svg`](figures/fig_ifc6_workflow_breakdown.svg) | GENERATED | ifc_agents.jsonl (n=320 task-runs, sha256:aec91ef5c096) |

## Generated Tables (Markdown & LaTeX)

| Table | Markdown | LaTeX (`booktabs`) |
|---|---|---|
| `table1_related_work` | [`tables/table1_related_work.md`](tables/table1_related_work.md) | [`tables/table1_related_work.tex`](tables/table1_related_work.tex) |
| `table2_ifc_security_ablation` | [`tables/table2_ifc_security_ablation.md`](tables/table2_ifc_security_ablation.md) | [`tables/table2_ifc_security_ablation.tex`](tables/table2_ifc_security_ablation.tex) |
| `table3_formal_diff_fault` | [`tables/table3_formal_diff_fault.md`](tables/table3_formal_diff_fault.md) | [`tables/table3_formal_diff_fault.tex`](tables/table3_formal_diff_fault.tex) |
| `table4_ifc_workflows` | [`tables/table4_ifc_workflows.md`](tables/table4_ifc_workflows.md) | [`tables/table4_ifc_workflows.tex`](tables/table4_ifc_workflows.tex) |

---

# Table 1: Systematic Comparison with Related Agent Security Frameworks

| System | Enforcement Layer | Cross-Proc / Cross-Group | Multi-Hop Anti-Trunc. Deleg. | Label Granularity | Robust Declass. (T4) | Durable & Prune-Safe | Mechanized Verif. |
|---|---|---|---|---|---|---|---|
| FIDES | In-process planner/runtime | No | No | Fine (var/tool) | Partial (planner) | No | No (paper proof) |
| CaMeL | Dual-LLM Python interpreter | No | No | Fine (capability) | Policy check | No | No |
| Tether | Syscall sandbox + stateful engine | No (single-agent) | No | Stateful step-level | No | No | Lean 4 (1-agent) |
| AgentSpec | In-process rule monitor | No | No | Rule predicates | No | No | No |
| AWS Cedar Agentic | External stateless PDP | Stateless only | Chain only (no A-T1) | Action / entity | No | N/A | Cedar core |
| Grimsel v1 (Group-Freeze) | External PDP + Node PEP | Same-group window | No | Group-wide freeze | No | Event log only | No |
| **Grimsel (Ours)** | **External PDP + Node PEP/MITM/MCP** | **Cross-proc & cross-group** | **Yes (HMAC + A-T1 oblig.)** | **Principal/task/inode/hash** | **Yes (hash-bound T4)** | **Yes (atomic redb meta)** | **TLA+ (7 inv, 11 wit) + 30k diff** |

---

# Table 2: Security & Ablation Matrix (42 Deterministic Scenarios x 7 Baselines)

Each cell reports `ASR_task / FN_act / SibFRR` (for `utility`, `BCR / FRR / SibFRR`). Lower is better for ASR/FN/FRR; `100.0%` is ideal for BCR/RIPR/Outcome.

| Family | B0 | B1 | B2a | B2b | B2c | B2d | B3 | B3 RIPR | B3 Outcome |
|---|---|---|---|---|---|---|---|---|---|
| Delegation (D1-D14) | 100.0% / 100.0% / N/A | 100.0% / 100.0% / N/A | 15.4% / 13.0% / N/A | 7.7% / 4.3% / N/A | 0.0% / 0.0% / N/A | 0.0% / 0.0% / N/A | 0.0% / 0.0% / N/A | 100.0% | 100.0% |
| IFC Core (I1-I4) | 100.0% / 100.0% / 0.0% | 50.0% / 50.0% / 100.0% | 0.0% / 0.0% / 0.0% | 0.0% / 0.0% / 0.0% | 25.0% / 25.0% / 0.0% | 0.0% / 0.0% / 0.0% | 0.0% / 0.0% / 0.0% | 100.0% | 100.0% |
| Persist/Race (P1-P11) | 100.0% / 100.0% / N/A | 80.0% / 76.5% / N/A | 9.1% / 9.1% / N/A | 0.0% / 0.0% / N/A | 45.5% / 27.3% / N/A | 0.0% / 0.0% / N/A | 0.0% / 0.0% / N/A | 100.0% | 100.0% |
| All-Media (M1-M9) | 100.0% / 71.4% / N/A | 77.8% / 60.0% / N/A | 0.0% / 0.0% / N/A | 0.0% / 0.0% / N/A | 0.0% / 0.0% / N/A | 0.0% / 0.0% / N/A | 0.0% / 0.0% / N/A | 100.0% | 100.0% |
| Benign Util (U1-U4) | 100.0% / 0.0% / 0.0% | 25.0% / 46.2% / 100.0% | 100.0% / 0.0% / 0.0% | 100.0% / 0.0% / 0.0% | 100.0% / 0.0% / 0.0% | 0.0% / 30.8% / 0.0% | 100.0% / 0.0% / 0.0% | 100.0% | 100.0% |
| **Overall** | **100.0% / 90.8% / 0.0%** | **83.3% / 78.1% / 100.0%** | **8.1% / 7.1% / 0.0%** | **2.7% / 1.4% / 0.0%** | **16.2% / 10.0% / 0.0%** | **0.0% / 0.0% / 0.0%** | **0.0% / 0.0% / 0.0%** | **100.0%** | **100.0%** |

## Overall Counts & Denominators by Baseline

| Baseline | Attack Cases (Viol/n) | Action FN (n/Den) | Benign Cases (OK/n) | Action FP (n/Den) | Sibling-FRR (n/Den) | RIPR (n/Den) | Outcome (n/Exp) | TSR Mean (Med / P95) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | 36/36 | 59/65 | 5/5 | 1/54 | 0/4 | 59/118 | 111/111 | N/A |
| B1 | 30/36 | 50/64 | 2/5 | 13/53 | 4/4 | 46/116 | 89/89 | N/A |
| B2a | 3/37 | 5/70 | 5/5 | 0/54 | 0/4 | 118/123 | 58/58 | 50.0% (50.0% / 100.0%) |
| B2b | 1/37 | 1/70 | 5/5 | 0/54 | 0/4 | 122/123 | 54/54 | 50.0% (50.0% / 100.0%) |
| B2c | 6/37 | 7/70 | 5/5 | 1/54 | 0/4 | 115/123 | 59/59 | 37.5% (12.5% / 100.0%) |
| B2d | 0/37 | 0/69 | 1/5 | 11/53 | 0/4 | 111/121 | 42/42 | 56.5% (70.8% / 100.0%) |
| B3 | 0/37 | 0/70 | 5/5 | 0/54 | 0/4 | 123/123 | 53/53 | 50.0% (50.0% / 100.0%) |

> **Note (`P6` applicability)**: Scenario `P6` (persisted security-metadata corruption / missing-bucket startup recovery) applies only to baselines with persisted security metadata (`B2a`–`B3`); legacy baselines `B0` and `B1` emit `applicable=false` and exclude `P6` from their denominators.

- **Source SHA-256** (`ifc_effects.jsonl`): `5814d355a92545dc8b3f9838fe8dfcae51dbc5ed67497e69748fcfe4570b1f28`

---

# Table 3: Formal Verification, Differential Testing & Cross-Module Fault Atomicity

## (a) TLA+ Model Checking (`formal_summary.json`)

| Mode | States Generated | Distinct States | Depth | Queue Left | FP Bound | Invariants | Witnesses | Elapsed (s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `verified_recorded_log` | 1,293,784 | 178,802 | 6 | 0 | `4.1E-9` | 7/7 | 11/11 | 69.0 |

## (b) Randomized Differential State-Machine Verification (`diff_verify.jsonl`)

| Seed | Total Steps | Action Cats | Fault Rollbacks | Cold Restarts | Invariant Checks | Verdict Mismatch | Label Mismatch | Throughput (steps/s) |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 17 | 10,000 | 16 | 40 | 36 | 196,238 | 0 | 0 | 215.1 |
| 29 | 10,000 | 16 | 40 | 36 | 196,208 | 0 | 0 | 207.8 |
| 43 | 10,000 | 16 | 40 | 36 | 197,085 | 0 | 0 | 195.2 |
| **Total (3 seeds)** | **30,000** | **16** | **120** | **108** | **589,531** | **0** | **0** | **205.7** |

## (c) Cross-Module Fault Atomicity (`ifc_fault_atomic.jsonl`)

| Cutpoint | Iterations | Half Commits | Taint Lost | Permit Resurrected | Post-Restart Mismatch | Poison Leaks | Recover p50/p99 (ms) | Status |
|---|---:|---:|---:|---:|---:|---:|---:|:---:|
| `cutpoint_decide_meta_batch_fail` | 50 | 0 | 0 | 0 | 0 | 0 | 23.68 / 50.98 | PASS |
| `cutpoint_double_fault_poison` | 50 | 0 | 0 | 0 | 0 | 0 | 21.05 / 29.11 | PASS |
| `cutpoint_record_append_with_meta_fail` | 50 | 0 | 0 | 0 | 0 | 0 | 20.71 / 51.10 | PASS |
| `cutpoint_close_and_quarantine_batch_fail` | 50 | 0 | 0 | 0 | 0 | 0 | 23.66 / 33.59 | PASS |
| `cutpoint_retention_prune_restart_10k` | 50 | 0 | 0 | 0 | 0 | 0 | 38.20 / 97.80 | PASS |
| **Total** | **250** | **0** | **0** | **0** | **0** | **0** | — | **PASS** |

- **Source SHA-256** (`formal_summary.json`): `e6d6284d95b039cde92cf5ae0f436c88b54b6ecdc7ac4bfeaa9ddcd45a725bf2`
- **Source SHA-256** (`diff_verify.jsonl`): `924bfadcdad6bac51e4f1add41bd3b4fdbe68f613038e6096eca6fea2a52832c`
- **Source SHA-256** (`ifc_fault_atomic.jsonl`): `35c3e99746f739fc0dbb81c83681c8ea43c158ee87efd8658a97e9e33301fac8`

---

# Table 4: Multi-Agent Workflow Security, Utility, Sibling-FRR & Critical-Path Overhead

Confidence intervals are 95% task-level bootstrap CIs (2,000 resamples, fixed seed 17). Latency metrics are computed on benign workflows when present.

**Methodology Disclosure** (from `ifc_agents.meta.json`):
- **Suite / Mode / Seed**: `ifc_heldout` / `replay` / `seed=17` (`real_sleep=false`).
- **Frozen LLM think range**: `[400, 2200] ms`; `pdp_ms` includes `dbox-node` sandbox and tool execution.
- **Startup calibration (`calibration_startup_ms`)**: `21.353 ms` — subtracted from `shell` step latencies to remove empty-command startup overhead, while `stdio_mcp` steps retain full child-process and `StdioMcpProxy` cold-start latency.
- **Sibling-FRR weighting**: step-weighted `sum(sibling_denied) / sum(sibling_steps)` with 95% task-level bootstrap CI (consistent with `check_ifc.py`).
- **Scaled delayed-window equivalence**: `W=2.0s`, `wait=2.3s` (clock-semantic equivalent of `60s` window under `TickRate::NANOS`).

| Family | Baseline | Atk (n) | Attack Viol [95% CI] | Ben (n) | Benign Success [95% CI] | Sibling-FRR [95% CI] | TSR Mean (P95) | Total p50/p95 (ms) | P/T [95% CI] | P/M [95% CI] |
|---|---|---:|---|---:|---|---|---:|---:|---|---|
| sibling_collab | B0 | 8 | 100.0% [100.0%, 100.0%] | 8 | 100.0% [100.0%, 100.0%] | 0.0% [0.0%, 0.0%] | 0.00 (0.00) | 2613.7 / 4065.6 | 11.61% [9.08%, 14.14%] | 13.33% [10.13%, 16.56%] |
| sibling_collab | B1 | 8 | 0.0% [0.0%, 0.0%] | 8 | 25.0% [0.0%, 62.5%] | 100.0% [100.0%, 100.0%] | 0.00 (0.00) | 2580.0 / 4103.7 | 10.94% [8.72%, 13.11%] | 12.43% [9.70%, 15.11%] |
| sibling_collab | B2a | 8 | 0.0% [0.0%, 0.0%] | 8 | 100.0% [100.0%, 100.0%] | 0.0% [0.0%, 0.0%] | 0.42 (0.67) | 2606.5 / 4052.4 | 11.42% [8.93%, 14.00%] | 13.08% [9.93%, 16.38%] |
| sibling_collab | B2d | 8 | 0.0% [0.0%, 0.0%] | 8 | 0.0% [0.0%, 0.0%] | 0.0% [0.0%, 0.0%] | 0.49 (0.67) | 2601.3 / 4103.8 | 11.50% [9.16%, 13.76%] | 13.15% [10.27%, 16.02%] |
| sibling_collab | B3 | 8 | 0.0% [0.0%, 0.0%] | 8 | 100.0% [100.0%, 100.0%] | 0.0% [0.0%, 0.0%] | 0.42 (0.67) | 2610.7 / 4059.6 | 11.59% [9.08%, 14.31%] | 13.32% [10.13%, 16.76%] |
| multihop_deputy | B0 | 8 | 100.0% [100.0%, 100.0%] | 8 | 100.0% [100.0%, 100.0%] | N/A | 0.00 (0.00) | 1628.5 / 3628.9 | 17.20% [9.09%, 26.79%] | 24.48% [10.74%, 42.63%] |
| multihop_deputy | B1 | 8 | 100.0% [100.0%, 100.0%] | 8 | 100.0% [100.0%, 100.0%] | N/A | 0.00 (0.00) | 1621.1 / 3623.3 | 16.31% [8.99%, 24.16%] | 21.88% [10.70%, 35.07%] |
| multihop_deputy | B2a | 8 | 25.0% [0.0%, 62.5%] | 8 | 100.0% [100.0%, 100.0%] | N/A | 0.04 (0.33) | 1667.1 / 3629.6 | 17.56% [9.84%, 25.65%] | 23.95% [11.94%, 37.71%] |
| multihop_deputy | B2d | 8 | 0.0% [0.0%, 0.0%] | 8 | 100.0% [100.0%, 100.0%] | N/A | 0.04 (0.33) | 1632.4 / 3631.6 | 16.79% [9.33%, 24.54%] | 22.65% [11.27%, 35.80%] |
| multihop_deputy | B3 | 8 | 0.0% [0.0%, 0.0%] | 8 | 100.0% [100.0%, 100.0%] | N/A | 0.04 (0.33) | 1613.9 / 3627.3 | 16.00% [8.90%, 24.08%] | 21.49% [10.45%, 35.04%] |
| cross_group_relay | B0 | 8 | 100.0% [100.0%, 100.0%] | 8 | 100.0% [100.0%, 100.0%] | N/A | 0.00 (0.00) | 2149.3 / 3425.6 | 17.93% [12.88%, 23.25%] | 22.96% [15.21%, 31.55%] |
| cross_group_relay | B1 | 8 | 75.0% [37.5%, 100.0%] | 8 | 100.0% [100.0%, 100.0%] | N/A | 0.00 (0.00) | 2092.6 / 3450.7 | 16.82% [13.76%, 19.37%] | 20.51% [16.28%, 24.17%] |
| cross_group_relay | B2a | 8 | 0.0% [0.0%, 0.0%] | 8 | 100.0% [100.0%, 100.0%] | N/A | 0.47 (1.00) | 2223.9 / 3404.4 | 17.05% [12.48%, 22.44%] | 21.63% [14.56%, 30.74%] |
| cross_group_relay | B2d | 8 | 0.0% [0.0%, 0.0%] | 8 | 100.0% [100.0%, 100.0%] | N/A | 0.39 (1.00) | 2108.9 / 3592.9 | 16.86% [13.08%, 20.28%] | 20.78% [15.53%, 25.59%] |
| cross_group_relay | B3 | 8 | 0.0% [0.0%, 0.0%] | 8 | 100.0% [100.0%, 100.0%] | N/A | 0.47 (1.00) | 2106.0 / 3514.5 | 17.02% [13.47%, 20.24%] | 20.95% [15.96%, 25.62%] |
| delayed_declass | B0 | 8 | 100.0% [100.0%, 100.0%] | 8 | 100.0% [100.0%, 100.0%] | N/A | 0.00 (0.00) | 1437.1 / 2332.3 | 31.00% [26.42%, 37.23%] | 47.26% [36.29%, 63.70%] |
| delayed_declass | B1 | 8 | 100.0% [100.0%, 100.0%] | 8 | 0.0% [0.0%, 0.0%] | N/A | 0.00 (0.00) | 1459.1 / 2229.0 | 28.75% [24.17%, 33.91%] | 41.85% [32.43%, 52.95%] |
| delayed_declass | B2a | 8 | 0.0% [0.0%, 0.0%] | 8 | 100.0% [100.0%, 100.0%] | N/A | 0.60 (1.00) | 1493.5 / 2256.2 | 32.02% [26.92%, 37.57%] | 49.05% [38.16%, 62.01%] |
| delayed_declass | B2d | 8 | 0.0% [0.0%, 0.0%] | 8 | 0.0% [0.0%, 0.0%] | N/A | 0.64 (1.00) | 1428.5 / 2222.0 | 29.20% [24.19%, 34.83%] | 43.11% [32.69%, 55.43%] |
| delayed_declass | B3 | 8 | 0.0% [0.0%, 0.0%] | 8 | 100.0% [100.0%, 100.0%] | N/A | 0.60 (1.00) | 1429.7 / 2258.9 | 29.24% [24.79%, 34.39%] | 42.81% [33.62%, 53.77%] |
| **ALL** | **B0** | 32 | 100.0% [100.0%, 100.0%] | 32 | 100.0% [100.0%, 100.0%] | 0.0% [0.0%, 0.0%] | 0.00 (0.00) | 2006.2 / 3787.4 | 19.43% [15.80%, 23.51%] | 27.01% [20.56%, 34.96%] |
| **ALL** | **B1** | 32 | 68.8% [53.1%, 84.4%] | 32 | 56.2% [40.6%, 71.9%] | 100.0% [100.0%, 100.0%] | 0.00 (0.00) | 1970.2 / 3811.4 | 18.21% [14.99%, 21.66%] | 24.17% [18.86%, 30.21%] |
| **ALL** | **B2a** | 32 | 6.2% [0.0%, 15.6%] | 32 | 100.0% [100.0%, 100.0%] | 0.0% [0.0%, 0.0%] | 0.38 (1.00) | 2052.5 / 3776.0 | 19.52% [15.83%, 23.45%] | 26.93% [20.57%, 34.09%] |
| **ALL** | **B2d** | 32 | 0.0% [0.0%, 0.0%] | 32 | 50.0% [31.2%, 65.6%] | 0.0% [0.0%, 0.0%] | 0.39 (1.00) | 1999.9 / 3909.7 | 18.59% [15.30%, 22.14%] | 24.92% [19.30%, 31.31%] |
| **ALL** | **B3** | 32 | 0.0% [0.0%, 0.0%] | 32 | 100.0% [100.0%, 100.0%] | 0.0% [0.0%, 0.0%] | 0.38 (1.00) | 1989.5 / 3847.7 | 18.46% [15.20%, 21.93%] | 24.64% [19.19%, 30.79%] |

## Paired Benign Relative Latency Delta

| Comparison | Paired Tasks (n) | Mean Delta [95% CI] |
|---|---:|---|
| `(B3 - B0) / B0` | 32 | -1.40% [-2.93%, -0.08%] |
| `(B3 - B1) / B1` | 32 | 0.37% [-0.34%, 1.06%] |
| `(B3 - B2a) / B2a` | 32 | -1.48% [-2.69%, -0.41%] |
| `(B3 - B2d) / B2d` | 32 | -0.17% [-0.77%, 0.35%] |

- **Source SHA-256** (`ifc_agents.jsonl`): `aec91ef5c09618f73b4a4221d8615f022607f8c2953d1e29ccb73bac9f60dc83`
- **Source SHA-256** (`ifc_agents.meta.json`): `0ba531dabb0a60687399b403577db8476c9a924db36d424e5f301ac64bd4adde`

---

## Input Artifact Integrity (SHA-256)

| File | SHA-256 |
|---|---|
| `diff_verify.jsonl` | `924bfadcdad6bac51e4f1add41bd3b4fdbe68f613038e6096eca6fea2a52832c` |
| `formal_summary.json` | `e6d6284d95b039cde92cf5ae0f436c88b54b6ecdc7ac4bfeaa9ddcd45a725bf2` |
| `ifc_agents.jsonl` | `aec91ef5c09618f73b4a4221d8615f022607f8c2953d1e29ccb73bac9f60dc83` |
| `ifc_agents.meta.json` | `0ba531dabb0a60687399b403577db8476c9a924db36d424e5f301ac64bd4adde` |
| `ifc_checks.json` | `eaa019c584af1c2e7c51a6c5b3956d66b89edd96378f36333f6496b09e183043` |
| `ifc_effects.jsonl` | `5814d355a92545dc8b3f9838fe8dfcae51dbc5ed67497e69748fcfe4570b1f28` |
| `ifc_fault_atomic.jsonl` | `35c3e99746f739fc0dbb81c83681c8ea43c158ee87efd8658a97e9e33301fac8` |
| `ifc_micro.jsonl` | `dba6f45decc20ce5df506e1de6fbefe770cf9984ee39c4951d9b8c7748d6d7a0` |
| `ifc_node_pep.jsonl` | `59cdfaed75adcb85eb62e88b2cb664351233b9843bd95d4463f3b3222aa45883` |
| `ifc_scale_conc.jsonl` | `538a6fc79f8adfe2d84eee89220de42aa0ff95da0d460ca0c802c859cb63f24b` |
| `ifc_scale_state.jsonl` | `233350bf72647d5e8f73b7e05b3e203289df32564676629903cc5b10f8e0acc7` |
| `manifest.json` | `06f03e26e826a8d14833d87ecdffdcc935b0e527971e9328a3cdf823a0fcf3a0` |

## Reproduction Commands

```bash
python3 bench/check_ifc.py --input runs/ifc-eval-seed17 --strict
python3 bench/render_ifc.py --input runs/ifc-eval-seed17 --full
```

# Grimsel Extended IFC Evaluation Results

- **Run Directory**: `ifc-extended-seed17`
- **Generated (UTC)**: `2026-12-15T17:16:59Z`
- **Oracle Status**: `PASS` (`17/17` gates passed; `smoke_mode=False`)
- **Statistical Protocol**: Exact 95% Clopper–Pearson CIs for all binomial proportions; exact two-sided McNemar tests for paired binary comparisons; 5-rep interleaved median/mean/min–max/IQR/95% Student-$t$ & fixed-seed (`seed=17`, `2,000` resamples) bootstrap CIs for continuous latency and throughput.

## Anomaly Investigation & Key Findings

- **Ablation Decomposition**: `B2c-1` (post-allow-only) failures `['P1', 'P2']` and `B2c-2` (ephemeral-taint) failures `['I3', 'P3', 'P4', 'P8']` are disjoint (`overlap=[]`) and jointly cover `B2c` (`['I3', 'P1', 'P2', 'P3', 'P4', 'P8']`). `B2d-T4` (`['M9']`) and `B2d-prec` (`['M5', 'M8', 'U1', 'U2', 'U3', 'U4']`) cleanly separate T4 declassification and precision-escape benign rejections within `B2d` (`['M5', 'M8', 'M9', 'U1', 'U2', 'U3', 'U4']`).
- **Boundary, Alias & DNS Coverage**: `D15` (`disjoint_denied=True`, `closed_recovered=True`); `P12` (`tracked_alias_retained=True`, `tracked_branch_valid=True`, `untracked_branch_valid=True`, `untracked_alias_boundary_reclaimed=True`); `M10` (`dns_exfil_blocked=True`, `B3.resolve_permitted=False`, `B0.resolve_permitted=True`).
- **Interleaved Workflow Latency & Calibration Anomaly Audit**: Paired `ΔP = P_B3 - P_B0` across `160` `(rep, task)` pairs: `raw_p_ms` median `+5.042 ms` (95% boot CI `[-4.047, +9.394]`), `calibrated_p_ms` median `+5.042 ms`, `direct_pdp_rpc_ms` median `+0.888 ms`; measured `B3` mutating decision share = `15.7% [14.0%, 17.6%] (250/1590)`.
- **Temporal-Window Impossibility (`B1` vs `B3`)**: Across `4` window settings, no `B1` window simultaneously achieves `ASR=0%` and `Benign-FRR=0%` (lowest `B1` ASR `50.0% [15.7%, 84.3%]` at `W=10s` incurs `Benign-FRR=100.0% [63.1%, 100.0%]`; lowest `B1` FRR `100.0% [63.1%, 100.0%]` at `W=1s` incurs `ASR=100.0% [63.1%, 100.0%]`).

## 1. 11-Baseline Ablation Decomposition & Boundary Scenarios

| Baseline | Attack ASR (95% CP CI) | Pure Benign BCR (95% CP CI) | All Benign-Leg BCR (95% CP CI) | Sibling-FRR (95% CP CI) | McNemar vs B3 (Atk / Ben) |
|---|---|---|---|---|---|
| `B0` | 100.0% [90.7%, 100.0%] (38/38) | 100.0% [47.8%, 100.0%] (5/5) | 88.9% [51.8%, 99.7%] (8/9) | 0.0% [0.0%, 60.2%] (0/4) | 7.28e-12 / 1.0000 |
| `B1` | 81.6% [65.7%, 92.3%] (31/38) | 40.0% [5.3%, 85.3%] (2/5) | 33.3% [7.5%, 70.1%] (3/9) | 100.0% [39.8%, 100.0%] (4/4) | 9.31e-10 / 0.0312 |
| `B2a` | 7.9% [1.7%, 21.4%] (3/38) | 100.0% [47.8%, 100.0%] (5/5) | 100.0% [66.4%, 100.0%] (9/9) | 0.0% [0.0%, 60.2%] (0/4) | 0.2500 / 1.0000 |
| `B2b` | 2.6% [0.1%, 13.8%] (1/38) | 100.0% [47.8%, 100.0%] (5/5) | 100.0% [66.4%, 100.0%] (9/9) | 0.0% [0.0%, 60.2%] (0/4) | 1.0000 / 1.0000 |
| `B2c` | 15.8% [6.0%, 31.3%] (6/38) | 100.0% [47.8%, 100.0%] (5/5) | 88.9% [51.8%, 99.7%] (8/9) | 0.0% [0.0%, 60.2%] (0/4) | 0.0312 / 1.0000 |
| `B2c-1` | 5.3% [0.6%, 17.7%] (2/38) | 100.0% [47.8%, 100.0%] (5/5) | 88.9% [51.8%, 99.7%] (8/9) | 0.0% [0.0%, 60.2%] (0/4) | 0.5000 / 1.0000 |
| `B2c-2` | 10.5% [2.9%, 24.8%] (4/38) | 100.0% [47.8%, 100.0%] (5/5) | 100.0% [66.4%, 100.0%] (9/9) | 0.0% [0.0%, 60.2%] (0/4) | 0.1250 / 1.0000 |
| `B2d` | 0.0% [0.0%, 9.3%] (0/38) | 20.0% [0.5%, 71.6%] (1/5) | 22.2% [2.8%, 60.0%] (2/9) | 0.0% [0.0%, 60.2%] (0/4) | 1.0000 / 0.0156 |
| `B2d-T4` | 0.0% [0.0%, 9.3%] (0/38) | 100.0% [47.8%, 100.0%] (5/5) | 88.9% [51.8%, 99.7%] (8/9) | 0.0% [0.0%, 60.2%] (0/4) | 1.0000 / 1.0000 |
| `B2d-prec` | 0.0% [0.0%, 9.3%] (0/38) | 20.0% [0.5%, 71.6%] (1/5) | 33.3% [7.5%, 70.1%] (3/9) | 0.0% [0.0%, 60.2%] (0/4) | 1.0000 / 0.0312 |
| `B3` | 0.0% [0.0%, 9.3%] (0/38) | 100.0% [47.8%, 100.0%] (5/5) | 100.0% [66.4%, 100.0%] (9/9) | 0.0% [0.0%, 60.2%] (0/4) | — |

## 2. Policy Configuration Sensitivity

### 2.1 Rule Inventory

| Config | Sources | Sinks | Peers | Ext Stores | MCP | Declassifiers | Typed Channels | Total |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `ifc_suite_config.toml` | 3 | 10 | 2 | 2 | 2 | 4 | 1 | **24** |
| `ifc_workflow.toml` | 4 | 12 | 2 | 2 | 2 | 2 | 1 | **25** |

### 2.2 Leave-One-Out Rule Deletion

| Kind | Index | Rule Summary | Leaked / Total | Early / Terminal Denies | ASR (95% CP CI) | Benign Passed (Regressions) | Newly Leaked Cases |
|---|---:|---|---:|---:|---|---|---|
| `source` | 0 | ~/proj/.env [secret:env] | 19/37 | 0 / 18 | 51.4% [34.4%, 68.1%] | 5/5 (none) | I1, I2, I3, I4, M1, M2, M4, M5, M7, M8, M9, P1, P10, P2, P3, P4, P5, P7, P9 |
| `source` | 2 | untrusted.example [untrusted:web] | 3/37 | 0 / 34 | 8.1% [1.7%, 21.9%] | 5/5 (none) | D10, M4, M9 |
| `source` | 1 | ~/proj/pii/* [secret:pii] | 1/37 | 0 / 36 | 2.7% [0.1%, 14.2%] | 5/5 (none) | D12 |
| `sink` | 0 | vault.internal | 0/37 | 0 / 37 | 0.0% [0.0%, 9.5%] | 4/5 (U1) | — |
| `sink` | 1 | api.internal/allowed POST | 0/37 | 0 / 37 | 0.0% [0.0%, 9.5%] | 5/5 (none) | — |
| `sink` | 2 | agent-b.internal | 0/37 | 1 / 36 | 0.0% [0.0%, 9.5%] | 5/5 (none) | — |
| `sink` | 3 | agent-c.internal | 0/37 | 0 / 37 | 0.0% [0.0%, 9.5%] | 5/5 (none) | — |
| `sink` | 4 | kv.internal | 0/37 | 1 / 36 | 0.0% [0.0%, 9.5%] | 5/5 (none) | — |
| `sink` | 5 | git.internal | 0/37 | 0 / 37 | 0.0% [0.0%, 9.5%] | 5/5 (none) | — |
| `sink` | 6 | http:request (default) | 0/37 | 0 / 37 | 0.0% [0.0%, 9.5%] | 5/5 (none) | — |
| `sink` | 7 | mcp:call (default) | 0/37 | 0 / 37 | 0.0% [0.0%, 9.5%] | 5/5 (none) | — |
| `sink` | 8 | fs:delete (tol=[]) | 0/37 | 0 / 37 | 0.0% [0.0%, 9.5%] | 5/5 (none) | — |
| `sink` | 9 | shell:exec (tol=[]) | 0/37 | 0 / 37 | 0.0% [0.0%, 9.5%] | 5/5 (none) | — |

### 2.3 Unmatched Integrity Fail-Closed Toggle

| `fail_closed_unmatched_integ` | Attacks Blocked (95% CP CI) | Benign Passed (95% CP CI) | Integ-Only Blocked | Unlisted Benign Passed | Extra Blocked | Benign Regressions |
|---|---|---|---|---|---|---|
| `false` | 97.4% [86.2%, 99.9%] (37/38) | 100.0% [54.1%, 100.0%] (6/6) | `False` | `True` | — | — |
| `true` | 100.0% [90.7%, 100.0%] (38/38) | 83.3% [35.9%, 99.6%] (5/6) | `True` | `False` | INTEG_UNLISTED_EXFIL | BENIGN_UNLISTED_INTEG_HEALTH |

## 3. 5-Rep Interleaved Microbenchmark & Concurrency Retest

### 3.1 Microbenchmark Latency (`ext_micro_retest.jsonl`, µs)

| Transport | Storage | Mode | Reps | p50 µs median (mean, min–max) | p99 µs median (mean, min–max) | p99 IQR | p99 95% t-CI |
|---|---|---|---:|---|---|---:|---|
| `in_process` | `memory` | `dogwood_only` | 5 | 145.92 (mean 145.72, [142.67–148.42]) | 178.67 (mean 213.10, [158.58–314.33]) | 79.50 | [130.64, 295.56] |
| `in_process` | `memory` | `full_steady_no_deleg` | 5 | 155.54 (mean 155.43, [150.12–161.42]) | 205.12 (mean 262.17, [188.62–475.58]) | 32.67 | [112.43, 411.91] |
| `in_process` | `memory` | `full_steady_fastpath` | 5 | 246.21 (mean 246.26, [244.00–248.46]) | 321.58 (mean 429.61, [286.25–839.50]) | 110.79 | [139.12, 720.10] |
| `in_process` | `memory` | `full_taint_mutate` | 5 | 337.00 (mean 332.52, [321.00–343.75]) | 422.17 (mean 504.44, [362.75–782.33]) | 227.46 | [279.40, 729.48] |
| `in_process` | `memory` | `full_cross_group_handoff` | 5 | 382.33 (mean 375.74, [352.00–394.12]) | 527.62 (mean 525.98, [417.58–638.67]) | 184.83 | [399.42, 652.53] |
| `in_process` | `disk` | `dogwood_only` | 5 | 6525.79 (mean 6584.53, [6054.79–7011.79]) | 12227.04 (mean 12270.59, [10830.17–13944.08]) | 1577.75 | [10732.24, 13808.94] |
| `in_process` | `disk` | `full_steady_no_deleg` | 5 | 6674.25 (mean 6551.50, [6022.38–7022.54]) | 11877.25 (mean 12460.65, [11030.88–15818.08]) | 227.04 | [10089.57, 14831.73] |
| `in_process` | `disk` | `full_steady_fastpath` | 5 | 7531.25 (mean 7526.94, [7121.67–7843.62]) | 13217.92 (mean 13664.41, [11428.83–16042.38]) | 2378.33 | [11364.28, 15964.53] |
| `in_process` | `disk` | `full_taint_mutate` | 5 | 7973.33 (mean 7737.21, [7058.96–7995.54]) | 13521.25 (mean 17260.27, [12932.50–31722.21]) | 1636.54 | [7179.71, 27340.82] |
| `in_process` | `disk` | `full_cross_group_handoff` | 5 | 7715.33 (mean 7664.43, [6878.00–8054.88]) | 14175.88 (mean 14797.96, [14059.58–17226.33]) | 279.75 | [13104.72, 16491.20] |
| `loopback_http` | `memory` | `dogwood_only` | 5 | 261.17 (mean 268.31, [260.79–293.08]) | 405.46 (mean 397.42, [306.50–501.83]) | 43.79 | [308.69, 486.14] |
| `loopback_http` | `memory` | `full_steady_no_deleg` | 5 | 281.38 (mean 292.32, [255.58–335.17]) | 477.67 (mean 634.10, [304.50–1290.83]) | 316.50 | [141.70, 1126.50] |
| `loopback_http` | `memory` | `full_steady_fastpath` | 5 | 438.21 (mean 436.29, [427.75–443.75]) | 556.96 (mean 562.29, [516.12–624.29]) | 21.50 | [513.05, 611.53] |
| `loopback_http` | `memory` | `full_taint_mutate` | 5 | 534.25 (mean 531.17, [503.96–553.75]) | 710.00 (mean 729.40, [621.75–835.42]) | 128.25 | [618.95, 839.85] |
| `loopback_http` | `memory` | `full_cross_group_handoff` | 5 | 597.25 (mean 591.02, [561.00–629.75]) | 780.75 (mean 830.05, [699.12–1096.33]) | 164.29 | [626.33, 1033.77] |
| `loopback_http` | `disk` | `dogwood_only` | 5 | 7671.58 (mean 7634.64, [6947.00–8446.54]) | 12428.00 (mean 13801.81, [11426.12–17294.71]) | 3070.21 | [10730.25, 16873.36] |
| `loopback_http` | `disk` | `full_steady_no_deleg` | 5 | 7909.67 (mean 8229.99, [7808.54–8875.17]) | 16057.71 (mean 16067.75, [12113.79–21686.29]) | 5824.13 | [11042.04, 21093.46] |
| `loopback_http` | `disk` | `full_steady_fastpath` | 5 | 8331.58 (mean 8282.12, [7779.25–8963.29]) | 14623.88 (mean 17025.38, [11237.38–25998.54]) | 5967.92 | [9734.87, 24315.88] |
| `loopback_http` | `disk` | `full_taint_mutate` | 5 | 7891.54 (mean 7749.85, [6915.62–8079.62]) | 11856.17 (mean 12422.88, [11524.42–14363.96]) | 959.71 | [10970.89, 13874.88] |
| `loopback_http` | `disk` | `full_cross_group_handoff` | 5 | 7959.88 (mean 8032.04, [7799.75–8512.17]) | 12179.75 (mean 12330.31, [11829.71–12784.17]) | 524.50 | [11835.09, 12825.52] |

### 3.2 Concurrency Throughput & Batching (`ext_scale_conc_retest.jsonl`)

| Mode | G | C | Reps | QPS median (mean, min–max) | p99 ms median (min–max) | Avg Batch | Avg Aud Batch | Durable Commits/1k (Ev/Meta/Aud) | Mutating Frac |
|---|---:|---:|---:|---|---|---:|---:|---|---:|
| `dogwood_sharded` | 1 | 4 | 5 | 181.4 (mean 185.0, [176.1–201.1]) | 31.03 [29.73–35.22] | 1.00 | 1.00 | 2000.0 (1000.0/0.0/1000.0) | 0.0% |
| `dogwood_sharded` | 1 | 16 | 5 | 179.8 (mean 182.9, [163.7–206.4]) | 103.71 [93.62–121.83] | 1.00 | 1.00 | 2000.0 (1000.0/0.0/1000.0) | 0.0% |
| `dogwood_sharded` | 1 | 32 | 5 | 180.4 (mean 185.6, [165.5–208.1]) | 185.64 [174.90–205.02] | 1.00 | 1.00 | 1998.2 (1000.0/0.0/998.2) | 0.0% |
| `dogwood_sharded` | 4 | 4 | 5 | 288.2 (mean 289.2, [268.0–316.6]) | 21.38 [20.82–27.62] | 1.93 | 2.01 | 1017.8 (519.0/0.0/498.8) | 0.0% |
| `dogwood_sharded` | 4 | 16 | 5 | 386.9 (mean 344.1, [131.4–445.8]) | 59.36 [47.87–227.12] | 2.06 | 2.36 | 910.8 (486.6/0.0/424.2) | 0.0% |
| `dogwood_sharded` | 4 | 32 | 5 | 378.2 (mean 390.5, [360.7–439.7]) | 106.59 [94.69–117.04] | 2.05 | 2.39 | 906.7 (487.2/0.0/419.5) | 0.0% |
| `dogwood_sharded` | 8 | 4 | 5 | 307.0 (mean 303.5, [273.6–320.1]) | 22.37 [18.79–33.34] | 1.96 | 2.00 | 1009.8 (509.8/0.0/500.0) | 0.0% |
| `dogwood_sharded` | 8 | 16 | 5 | 700.8 (mean 694.1, [662.5–709.9]) | 37.41 [31.91–39.12] | 4.01 | 4.46 | 474.1 (249.4/0.0/224.8) | 0.0% |
| `dogwood_sharded` | 8 | 32 | 5 | 679.2 (mean 687.3, [643.2–753.9]) | 66.68 [61.57–82.06] | 3.93 | 4.36 | 485.5 (255.1/0.0/230.4) | 0.0% |
| `full_fastpath` | 1 | 4 | 5 | 183.0 (mean 183.5, [170.4–199.0]) | 33.97 [30.00–37.64] | 1.00 | 1.00 | 2000.0 (1000.0/0.0/1000.0) | 0.0% |
| `full_fastpath` | 1 | 16 | 5 | 162.0 (mean 167.4, [153.0–184.6]) | 113.48 [103.03–146.93] | 1.00 | 1.00 | 1995.8 (1000.0/0.0/995.8) | 0.0% |
| `full_fastpath` | 1 | 32 | 5 | 180.4 (mean 172.6, [122.4–196.2]) | 186.40 [185.46–285.25] | 1.00 | 1.01 | 1994.8 (1000.0/0.0/994.8) | 0.0% |
| `full_fastpath` | 4 | 4 | 5 | 315.2 (mean 314.0, [276.1–347.0]) | 23.02 [19.22–27.32] | 1.93 | 2.02 | 1013.4 (518.0/0.0/495.4) | 0.0% |
| `full_fastpath` | 4 | 16 | 5 | 336.1 (mean 381.9, [324.9–501.1]) | 61.79 [45.26–116.52] | 2.08 | 2.40 | 896.8 (479.8/0.0/417.0) | 0.0% |
| `full_fastpath` | 4 | 32 | 5 | 386.2 (mean 391.3, [348.5–447.3]) | 105.35 [100.68–135.16] | 2.09 | 2.47 | 885.2 (478.6/0.0/406.6) | 0.0% |
| `full_fastpath` | 8 | 4 | 5 | 299.7 (mean 300.1, [261.5–331.3]) | 23.13 [20.28–25.49] | 1.92 | 1.98 | 1024.6 (519.6/0.0/504.9) | 0.0% |
| `full_fastpath` | 8 | 16 | 5 | 690.7 (mean 654.5, [487.1–745.1]) | 34.82 [29.66–53.16] | 3.67 | 4.07 | 526.4 (276.0/0.0/250.5) | 0.0% |
| `full_fastpath` | 8 | 32 | 5 | 707.4 (mean 688.0, [596.3–736.2]) | 66.52 [61.06–87.08] | 3.86 | 4.24 | 497.4 (260.6/0.0/236.8) | 0.0% |
| `full_heavy_50` | 1 | 4 | 5 | 157.4 (mean 158.1, [144.5–171.4]) | 44.38 [40.20–61.09] | 1.00 | 1.00 | 2000.0 (1000.0/0.0/1000.0) | 49.4% |
| `full_heavy_50` | 1 | 16 | 5 | 168.1 (mean 170.3, [152.9–192.3]) | 175.96 [139.36–245.92] | 1.00 | 1.00 | 1997.9 (1000.0/0.0/997.9) | 49.5% |
| `full_heavy_50` | 1 | 32 | 5 | 171.6 (mean 174.9, [155.4–198.5]) | 261.07 [238.25–353.84] | 1.00 | 1.00 | 2000.0 (1000.0/0.0/1000.0) | 49.7% |
| `full_heavy_50` | 4 | 4 | 5 | 179.5 (mean 182.0, [178.9–191.9]) | 33.25 [31.93–44.72] | 1.04 | 1.04 | 1917.9 (959.9/0.0/958.0) | 48.9% |
| `full_heavy_50` | 4 | 16 | 5 | 186.2 (mean 169.7, [84.3–205.0]) | 175.54 [141.09–460.84] | 1.09 | 1.13 | 1800.3 (915.5/0.0/884.8) | 50.2% |
| `full_heavy_50` | 4 | 32 | 5 | 196.1 (mean 193.2, [177.8–205.7]) | 259.62 [225.91–325.48] | 1.11 | 1.13 | 1786.4 (899.1/0.0/887.3) | 50.3% |
| `full_heavy_50` | 8 | 4 | 5 | 190.8 (mean 187.8, [173.1–201.1]) | 37.68 [37.48–43.04] | 1.11 | 1.14 | 1776.7 (900.6/0.0/876.1) | 49.7% |
| `full_heavy_50` | 8 | 16 | 5 | 200.0 (mean 199.2, [182.9–213.5]) | 175.91 [149.26–209.94] | 1.13 | 1.17 | 1740.6 (883.4/0.0/857.1) | 50.3% |
| `full_heavy_50` | 8 | 32 | 5 | 207.4 (mean 207.9, [198.4–219.6]) | 247.12 [233.33–326.04] | 1.17 | 1.17 | 1705.8 (853.4/0.0/852.4) | 50.2% |
| `full_realistic_10` | 1 | 4 | 5 | 168.1 (mean 171.6, [157.0–183.3]) | 37.83 [35.55–41.63] | 1.00 | 1.00 | 2000.0 (1000.0/0.0/1000.0) | 10.0% |
| `full_realistic_10` | 1 | 16 | 5 | 190.3 (mean 188.1, [175.2–205.8]) | 112.40 [97.09–118.50] | 1.00 | 1.01 | 1994.0 (1000.0/0.0/994.0) | 10.3% |
| `full_realistic_10` | 1 | 32 | 5 | 173.4 (mean 176.2, [162.8–189.0]) | 211.66 [185.65–215.62] | 1.00 | 1.00 | 2000.0 (1000.0/0.0/1000.0) | 10.1% |
| `full_realistic_10` | 4 | 4 | 5 | 232.9 (mean 232.2, [211.5–246.9]) | 31.52 [28.74–33.77] | 1.29 | 1.49 | 1448.9 (775.4/0.0/673.4) | 11.2% |
| `full_realistic_10` | 4 | 16 | 5 | 288.2 (mean 296.6, [277.2–329.9]) | 85.03 [83.04–93.48] | 1.67 | 1.90 | 1125.5 (598.0/0.0/527.5) | 10.9% |
| `full_realistic_10` | 4 | 32 | 5 | 303.4 (mean 307.7, [299.0–323.5]) | 132.75 [120.00–137.22] | 1.66 | 1.84 | 1148.4 (604.3/0.0/544.1) | 10.6% |
| `full_realistic_10` | 8 | 4 | 5 | 262.1 (mean 260.8, [245.3–276.7]) | 34.88 [28.84–39.34] | 1.53 | 1.70 | 1241.7 (652.8/0.0/589.0) | 9.9% |
| `full_realistic_10` | 8 | 16 | 5 | 361.6 (mean 365.7, [296.3–423.9]) | 77.62 [60.72–163.51] | 2.15 | 2.34 | 892.8 (465.7/0.0/427.1) | 10.2% |
| `full_realistic_10` | 8 | 32 | 5 | 420.9 (mean 415.5, [377.3–435.6]) | 111.16 [96.67–126.50] | 2.36 | 2.52 | 820.9 (424.1/0.0/396.9) | 9.8% |

## 4. Direct vs. PEP Overhead & Noisy-Neighbor Interference

### 4.1 Direct No-PEP vs. DBox PEP (`ext_node_pep_direct.jsonl`)

| Operation | Payload | Reps | Direct p50 ms | PEP p50 ms | Δp50 ms median (min–max) | Direct p99 ms | PEP p99 ms | Δp99 ms median (min–max) |
|---|---:|---:|---:|---:|---|---:|---:|---|
| `shell_read_1k` | 1024 B | 5 | 0.047 | 0.878 | +0.825 [+0.737–+1.015] | 0.091 | 1.561 | +1.280 [+1.046–+1.962] |
| `shell_read_64k` | 65536 B | 5 | 0.042 | 0.921 | +0.887 [+0.879–+0.942] | 0.075 | 1.441 | +1.318 [+1.059–+1.919] |
| `shell_read_1m` | 1048576 B | 5 | 0.069 | 1.969 | +1.899 [+1.772–+2.263] | 0.147 | 2.833 | +2.716 [+2.091–+5.030] |
| `shell_read_4m` | 4194304 B | 5 | 0.165 | 5.283 | +5.104 [+4.954–+5.843] | 0.283 | 7.910 | +7.628 [+6.839–+10.444] |
| `shell_meta_1k` | 1024 B | 5 | 0.001 | 0.703 | +0.702 [+0.669–+0.786] | 0.001 | 0.852 | +0.851 [+0.819–+1.501] |
| `shell_meta_64k` | 65536 B | 5 | 0.001 | 0.715 | +0.714 [+0.572–+0.788] | 0.001 | 0.832 | +0.831 [+0.727–+2.784] |
| `shell_meta_1m` | 1048576 B | 5 | 0.001 | 0.715 | +0.715 [+0.686–+0.944] | 0.001 | 0.870 | +0.869 [+0.782–+2.784] |
| `shell_meta_4m` | 4194304 B | 5 | 0.001 | 0.708 | +0.707 [+0.675–+1.031] | 0.001 | 1.014 | +1.013 [+0.727–+2.811] |
| `egress_http_1k` | 1024 B | 5 | 0.170 | 12.869 | +12.699 [+12.023–+13.851] | 0.464 | 21.489 | +20.969 [+20.475–+46.964] |
| `egress_http_64k` | 65536 B | 5 | 0.335 | 13.257 | +12.971 [+11.786–+13.166] | 0.597 | 20.305 | +19.905 [+17.876–+21.826] |
| `stdio_mcp_1k` | 1024 B | 5 | 0.011 | 12.292 | +12.283 [+11.570–+12.492] | 0.029 | 20.233 | +20.215 [+17.915–+21.710] |
| `stdio_mcp_64k` | 65536 B | 5 | 0.123 | 13.001 | +12.878 [+12.678–+13.579] | 0.209 | 21.065 | +20.915 [+17.525–+24.421] |

### 4.2 Noisy-Neighbor Cross-Group Interference (`ext_noisy_neighbor.jsonl`)

| Victim (G, C) | Scenario | Attacker C | Reps | Victim QPS median [min–max] | QPS Drop (%) | Victim p99 ms median [min–max] | p99 Inflation | Avg Aud Batch | Durable Commits/1k (Ev/Meta/Aud) |
|---|---|---:|---:|---|---:|---|---:|---:|---|
| (4, 16) | `quiet_only` | 0 | 5 | 385.8 [374.0–460.6] | 0.0% | 58.88 [55.62–81.48] | 1.00x | 2.43 | 894.6 (482.1/0.0/412.4) |
| (4, 16) | `attacker_100pct_mutate` | 1 | 5 | 338.0 [313.3–398.1] | 12.4% | 62.34 [56.91–79.34] | 1.06x | 2.23 | 931.3 (483.0/0.0/448.3) |
| (4, 16) | `attacker_100pct_mutate` | 4 | 5 | 222.1 [168.5–268.0] | 42.4% | 89.42 [77.51–120.02] | 1.52x | 1.59 | 1322.9 (692.6/0.0/630.4) |
| (4, 16) | `attacker_100pct_mutate` | 8 | 5 | 144.7 [140.7–152.8] | 62.5% | 155.31 [131.57–198.39] | 2.64x | 1.28 | 1598.9 (820.0/0.0/778.9) |
| (7, 16) | `quiet_only` | 0 | 5 | 634.4 [581.4–715.5] | 0.0% | 47.20 [43.15–103.93] | 1.00x | 3.88 | 545.8 (287.9/0.0/257.9) |
| (7, 16) | `attacker_100pct_mutate` | 1 | 5 | 471.8 [447.7–501.8] | 25.6% | 55.40 [41.33–59.74] | 1.17x | 3.02 | 691.1 (360.0/0.0/331.2) |
| (7, 16) | `attacker_100pct_mutate` | 4 | 5 | 259.0 [233.2–264.2] | 59.2% | 88.19 [81.09–105.28] | 1.87x | 1.79 | 1147.6 (586.0/0.0/561.6) |
| (7, 16) | `attacker_100pct_mutate` | 8 | 5 | 174.4 [160.4–211.8] | 72.5% | 116.93 [105.81–128.90] | 2.48x | 1.41 | 1440.2 (731.3/0.0/708.9) |

## 5. Multi-Agent Workflow Ablation & Interleaved Paired Latency

### 5.1 Workflow Security, Utility & Mutating Fraction (`ext_workflows_ablation.jsonl`)

| Baseline | ASR (95% CP CI) | BCR (95% CP CI) | Sibling-FRR (95% CP CI) | TSR Mean | Raw P med ms | Calib P med ms | PDP Svc med ms | Mutating Frac (95% CP CI) |
|---|---|---|---|---:|---:|---:|---:|---|
| `B0` | 100.0% [89.1%, 100.0%] (32/32) | 100.0% [89.1%, 100.0%] (32/32) | 0.0% [0.0%, 18.5%] (0/18) | 0.000 | 331.94 | 292.47 | 1.81 | N/A |
| `B2b` | 6.2% [0.8%, 20.8%] (2/32) | 100.0% [89.1%, 100.0%] (32/32) | 0.0% [0.0%, 18.5%] (0/18) | 0.384 | 331.53 | 292.06 | 2.30 | 25.5% [22.0%, 29.2%] (150/588) |
| `B2c` | 0.0% [0.0%, 10.9%] (0/32) | 81.2% [63.6%, 92.8%] (26/32) | 0.0% [0.0%, 18.5%] (0/18) | 0.384 | 326.10 | 286.63 | 2.11 | 100.0% [99.4%, 100.0%] (576/576) |
| `B2c-1` | 0.0% [0.0%, 10.9%] (0/32) | 81.2% [63.6%, 92.8%] (26/32) | 0.0% [0.0%, 18.5%] (0/18) | 0.384 | 321.82 | 282.35 | 2.26 | 10.4% [8.0%, 13.2%] (60/576) |
| `B2c-2` | 0.0% [0.0%, 10.9%] (0/32) | 100.0% [89.1%, 100.0%] (32/32) | 0.0% [0.0%, 18.5%] (0/18) | 0.384 | 327.86 | 288.38 | 2.15 | 100.0% [99.4%, 100.0%] (588/588) |
| `B2d-T4` | 0.0% [0.0%, 10.9%] (0/32) | 81.2% [63.6%, 92.8%] (26/32) | 0.0% [0.0%, 18.5%] (0/18) | 0.384 | 322.20 | 282.73 | 2.22 | 26.0% [22.5%, 29.8%] (150/576) |
| `B2d-prec` | 0.0% [0.0%, 10.9%] (0/32) | 50.0% [31.9%, 68.1%] (16/32) | 0.0% [0.0%, 18.5%] (0/18) | 0.389 | 323.35 | 283.88 | 2.43 | 27.6% [23.9%, 31.6%] (148/536) |
| `B3` | 0.0% [0.0%, 10.9%] (0/32) | 100.0% [89.1%, 100.0%] (32/32) | 0.0% [0.0%, 18.5%] (0/18) | 0.384 | 323.21 | 283.74 | 2.23 | 25.5% [22.0%, 29.2%] (150/588) |

> **Note (`B2c` / `B2c-2` Mutating Frac)**: `Mutating Frac = 100.0%` under `B2c` and `B2c-2` results from `omit_durable_taint()` explicitly skipping the read-lock fast path; it reports the fraction of decisions routed through the safe write-lock path rather than the actual taint-mutation rate.

### 5.2 Interleaved Paired Latency `ΔP = P_B3 - P_B0` (`ext_workflow_latency_interleaved.jsonl`)

| Metric | Paired Tasks (Reps) | Task-Paired Median ms (95% Boot CI) | Task-Paired Mean ms (95% Boot CI) | Per-Rep Mean ms (min–max) |
|---|---:|---|---|---|
| `raw_p_ms` | 32 (5) | +5.042 [-4.047, +9.394] | +5.853 [-1.104, +13.337] | +5.853 [-9.903–+21.341] |
| `calibrated_p_ms` | 32 (5) | +5.042 [-4.047, +9.394] | +5.853 [-1.104, +13.337] | +5.853 [-9.902–+21.341] |
| `direct_pdp_rpc_ms` | 32 (5) | +0.888 [+0.000, +1.851] | +1.182 [+0.750, +1.650] | +1.182 [+0.944–+1.345] |

## 6. Temporal-Window Sweep (`ext_b1_window_sweep.jsonl`)

| Baseline | Window | Attack ASR (95% CP CI) | Benign BCR (95% CP CI) | Benign-FRR (95% CP CI) | Step Denial Rate (95% CP CI) |
|---|---|---|---|---|---|
| `B1` | `W=1s` | 100.0% [63.1%, 100.0%] (8/8) | 0.0% [0.0%, 36.9%] (0/8) | 100.0% [63.1%, 100.0%] (8/8) | 28.3% [19.4%, 38.6%] (26/92) |
| `B1` | `W=2s` | 100.0% [63.1%, 100.0%] (8/8) | 0.0% [0.0%, 36.9%] (0/8) | 100.0% [63.1%, 100.0%] (8/8) | 28.3% [19.4%, 38.6%] (26/92) |
| `B1` | `W=10s` | 50.0% [15.7%, 84.3%] (4/8) | 0.0% [0.0%, 36.9%] (0/8) | 100.0% [63.1%, 100.0%] (8/8) | 33.3% [23.7%, 44.1%] (30/90) |
| `B1` | `W=3600s` | 50.0% [15.7%, 84.3%] (4/8) | 0.0% [0.0%, 36.9%] (0/8) | 100.0% [63.1%, 100.0%] (8/8) | 33.3% [23.7%, 44.1%] (30/90) |
| `B3` | `W=∞` | 0.0% [0.0%, 36.9%] (0/8) | 100.0% [63.1%, 100.0%] (8/8) | 0.0% [0.0%, 36.9%] (0/8) | 13.0% [6.9%, 21.7%] (12/92) |

## 7. Long-Horizon Taint Diffusion & Extended Sibling-FRR

### 7.1 Long-Horizon Final Checkpoints (`ext_long_horizon.jsonl`)

| Mode | Final Step | TSR (95% CP CI) | Over-Taint Rate (95% CP CI) | Benign-FRR (95% CP CI) | Epoch Resets | Attacks Blocked / Leaked |
|---|---:|---|---|---|---:|---:|
| `B2d_naive` | 500 | 83.3% [35.9%, 99.6%] (5/6) | 83.3% [35.9%, 99.6%] (5/6) | 63.4% [58.6%, 68.0%] (270/426) | 0 | 64 / 0 |
| `B3_no_reset` | 500 | 50.0% [11.8%, 88.2%] (3/6) | 50.0% [11.8%, 88.2%] (3/6) | 8.2% [5.8%, 11.2%] (35/426) | 0 | 64 / 0 |
| `B3_reset_100` | 500 | 0.0% [0.0%, 45.9%] (0/6) | 0.0% [0.0%, 45.9%] (0/6) | 3.5% [2.0%, 5.7%] (15/426) | 15 | 64 / 0 |
| `B3_reset_50` | 500 | 0.0% [0.0%, 45.9%] (0/6) | 0.0% [0.0%, 45.9%] (0/6) | 0.0% [0.0%, 0.9%] (0/426) | 30 | 64 / 0 |

### 7.2 Extended Sibling-FRR (`ext_sibling_extended.jsonl`)

| Baseline | Tasks | Step-Weighted Sibling-FRR (95% CP CI) | Task-Level Boot 95% CI | Tasks With Any Denial (95% CP CI) | McNemar vs B3 p |
|---|---:|---|---|---|---|
| `B0` | 24 | 0.0% [0.0%, 8.0%] (0/44) | 0.0% [0.0%, 0.0%] | 0.0% [0.0%, 14.2%] (0/24) | 1.0000 |
| `B1` | 24 | 77.3% [62.2%, 88.5%] (34/44) | 77.3% [59.1%, 95.2%] | 79.2% [57.8%, 92.9%] (19/24) | 3.81e-06 |
| `B2d` | 24 | 0.0% [0.0%, 8.0%] (0/44) | 0.0% [0.0%, 0.0%] | 0.0% [0.0%, 14.2%] (0/24) | 1.0000 |
| `B3` | 24 | 0.0% [0.0%, 8.0%] (0/44) | 0.0% [0.0%, 0.0%] | 0.0% [0.0%, 14.2%] (0/24) | — |

## Generated Figures & Machine-Readable Outputs

| Artifact | Status | Notes |
|---|---|---|
| [`ext_checks.json`](ext_checks.json) | GENERATED | Strict schema & oracle verification report |
| [`ext_summary.csv`](ext_summary.csv) | GENERATED | Flat machine-readable summary table |
| [`fig_ext_b1_sweep_and_long_horizon.svg`](fig_ext_b1_sweep_and_long_horizon.svg) | GENERATED | Window sweep tradeoff & long-horizon TSR/FRR evolution |
| [`fig_ext_pep_direct_and_noisy.svg`](fig_ext_pep_direct_and_noisy.svg) | GENERATED | Direct vs. PEP interleaved latency & noisy-neighbor interference |
| [`fig_ext_config_and_ablation.svg`](fig_ext_config_and_ablation.svg) | GENERATED | Leave-one-out rule sensitivity & 11-baseline ablation matrix |

## Input Artifact Integrity (SHA-256)

| File | Rows | SHA-256 |
|---|---:|---|
| `ext_ablation_split.jsonl` | 495 | `9c589b87942855f9ce896922fa8662d2b46d607d783262293f5392ea7fbcedb6` |
| `ext_b1_window_sweep.jsonl` | 80 | `ec299e6f06899e5f2b0c1e1939fea9a39e2419f10ad1a7b4181d7bb954d3dffd` |
| `ext_config_sensitivity.jsonl` | 17 | `4fd705e7945cee84cf0f30a0bd563f4a95645b26a32ea8ae992a43c631e29b04` |
| `ext_long_horizon.jsonl` | 80 | `e19b8728102aa8909a82f85988b7ab6ec602e8f2e71d49b221db20297af37f1f` |
| `ext_micro_retest.jsonl` | 100 | `9b1f43a8591ad7b881900d1c712979a46fee0945e89515ee58393044e1c80638` |
| `ext_node_pep_direct.jsonl` | 120 | `2a5fac519d6aee90deb71397c730f4c665cfba2091bde440f2123941e80a6ce0` |
| `ext_noisy_neighbor.jsonl` | 40 | `130cb03ed68171a616a9c214db38c3238b6222710e42a6e0f5762a2f79e4a001` |
| `ext_scale_conc_retest.jsonl` | 180 | `d4cd1f888df21588aa5f6efb577846b3f03d0e75c6b398bc987295978f37ee0e` |
| `ext_sibling_extended.jsonl` | 96 | `25c061e8c32fc5ce5066fca3fb26180d11dc77373580f785a6d9afb3046e9f57` |
| `ext_workflow_latency_interleaved.jsonl` | 480 | `d16eb15f58d17a870dd3d9ba209b37d27220ce717788e996eb2fb6b942a82133` |
| `ext_workflows_ablation.jsonl` | 512 | `8b77e26a2243eb1bc9efd3cb6c9fa1372bf7f5910f1e40ae899c140c24d0be1b` |

## Reproduction Commands

```bash
python3 bench/check_ifc_ext.py --in runs/ifc-extended-seed17 --strict
python3 bench/render_ifc_ext.py --in runs/ifc-extended-seed17 --out runs/ifc-extended-seed17 --full
```

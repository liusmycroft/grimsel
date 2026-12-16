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

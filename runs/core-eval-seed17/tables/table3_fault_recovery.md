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

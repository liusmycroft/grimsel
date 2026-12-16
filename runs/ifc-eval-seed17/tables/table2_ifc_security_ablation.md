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

# Formal Verification (`formal/`)

English | [简体中文](README_zh.md)

This directory contains the bounded TLA+ formal specification for **Grimsel**'s multi-hop delegation and cross-agent information flow control (IFC) state machine, along with its TLC model-checking configurations.

- `DboxDelegIfc.tla`: State machine specification, safety invariants, and non-vacuity reachability witnesses.
- `DboxDelegIfc.cfg`: Primary bounded TLC configuration.
- `DboxDelegIfc_Sensitivity.cfg`: Extended parameter sensitivity configuration.

## Verified Security Properties

The model checks five core security properties across normal operations, crash-restarts, retention log pruning, and hot policy reloads:

| Property | Invariant | What It Verifies |
|---|---|---|
| T1 Delegation Attenuation | `InvT1_DelegationAttenuation` | Delegated actions remain within the intersection of chain scopes and every upstream principal's permissions |
| T2 Anti-Truncation | `InvT2_NoTruncation` | Non-ambient principals and principals holding open delegation obligations cannot bypass them via direct calls |
| T3 Taint Monotonicity | `InvT3_TaintMonotonicity` | Confidentiality and integrity labels only grow along data flows and survive restarts and log pruning |
| T4 Robust Declassification & Endorsement | `InvT4_RobustDeclassification` | Only clean, non-ambient declassifiers outside an object's provenance may declassify or endorse objects |
| T5 Sink Noninterference | `InvT5_SinkNoninterference` | Lockstep self-composition ensures secrets never leak to low-clearance sinks |

Additional auxiliary invariants (`TypeOK` and `InvLockstep`) verify state well-formedness and lockstep alignment. Negated witness assertions at the bottom of `DboxDelegIfc.tla` confirm that every critical execution path is reachable rather than vacuously true.

## Reproducing with TLC

Requires Java 11+ and `tla2tools.jar` from [TLA+ Releases](https://github.com/tlaplus/tlaplus/releases). Run from `formal/`:

```bash
# 1. Syntax and semantic check (SANY)
java -cp tla2tools.jar tla2sany.SANY DboxDelegIfc.tla

# 2. Exhaustive bounded model check
java -XX:+UseParallelGC -Xmx4g -cp tla2tools.jar tlc2.TLC \
    -config DboxDelegIfc.cfg -workers auto -deadlock -cleanup DboxDelegIfc.tla
```

Recorded primary check (TLC2, Java 17, 8 workers): **1,293,784 states generated / 178,802 distinct states**, complete search depth 6 (`0 states left on queue`, `1 min 09 s`), **0 counterexamples** across all 7 invariants, and **11/11** reachability witnesses verified by switching to `VIEW WitnessView` and checking each negated assertion.

## Scope & Complementarity

The TLA+ model verifies bounded sequential state-machine semantics under standard cryptographic unforgeability and modeled propagation channels. Implementation-level concerns—glob intersection, HMAC verification, wall-clock expiry, persistence faults, and full HTTP/MCP proxy integration—are covered by the Rust unit and end-to-end test suites (`cargo +1.98.1 test --workspace`).

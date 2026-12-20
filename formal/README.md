# Formal Verification (`formal/`)

English | [简体中文](README_zh.md)

This directory contains the bounded TLA+ formal specification for **Grimsel**'s three-layer multi-hop delegation and white-box cross-agent information flow control (IFC) state machine, along with its TLC model-checking configurations.

- `DboxDelegIfc.tla`: Three-layer state machine specification, safety invariants, and non-vacuity reachability witnesses.
- `DboxDelegIfc.cfg`: Primary bounded TLC configuration (`MaxHops = 3`, `MaxFanout = 1`, `MaxEpoch = 1`, `MaxBits = 2`, `MaxLog = 3`, `MaxSteps = 5`, `Tasks = {t1}`).
- `DboxDelegIfc_Sensitivity.cfg`: Multi-task parameter sensitivity configuration (`MaxSteps = 4`, `Tasks = {t1, t2}`) exercising cross-task `ActiveUnionPc` taint union.

## Three-Layer Architecture in TLA+

The specification explicitly separates the three security layers with white-box set-inclusion policy predicates:

1. **Global Registry Facts**: Declarative facts only — snapshot-indexed principal direct roles (`DirectRolesAt(gen)`), role inheritance DAG (`RoleParents` with `coder -> reviewer` and `deliverer -> env-redactor` / `EffectiveRolesAt(gen, a)`), workspace membership and cross-group delegation rules, resource classification and business tags (`ResourceConfTags`, `ResourceDefectTags`, `ResourceBizTags`), peer endpoint map (`PeerMap`), shared external stores (`SharedStores`), and typed low-bandwidth channels (`TypedChannels`).
2. **Security Kernel Transitions**: Objective state transitions — active task union `(C, D)` (`ActiveUnionPc` / `EffectivePc`), normalized tag-to-class projection, `(agent, epoch, channel)` bit budgets (debited only when confidentiality payload labels are non-empty), monotonic object versioning (`objVer`), T4 provenance cleanliness (`KernelProvenanceClean`, requiring a clean independent approver on both transitions and scoping producer/provenance defect checks to `taint:declassify` so clean auditors can endorse tainted producers' outputs), one-time `Release Approval` nonce consumption (`usedNonces`), trusted `DboxCtx` (always populating `res_tags`) / `DboxTransition` (including `from_integ_classes` and `removed_integ_classes`) projection (`BuildDboxCtx` / `BuildTransitionCtx`), and atomic `Snapshot_v` bundle publication/rollback (`PublishBundle` / `RollbackBundle`).
3. **White-Box Policy Predicates**: Declarative set-inclusion rules over the kernel-projected context — transitive RBAC permissions over `EffectiveRolesAt(s.bundle.gen, a)` in `Verdict`, snapshot-dependent positive outbound clearance (`payload_conf_classes \subseteq ClearAt(s.bundle.gen, sink)` with clean `payload_integ_classes`), destructive action integrity guards (`integ_classes = {}`), delegated read checks over `res_conf`, and internal PDP transition guards (`transition.provenance_clean` with standalone `transition.approval_verified` or non-transitive `ctx.direct_roles` and positive `from_conf_classes` / `from_integ_classes` / `removed_integ_classes` bounds).

## Verified Security Properties

The model checks six core security properties across normal operations, crash-restarts, retention log pruning, and `Snapshot_v` publication/rollback:

| Property | Invariant | What It Verifies |
|---|---|---|
| T1 Delegation Attenuation | `InvT1_DelegationAttenuation` | Delegated actions remain within the intersection of chain scopes and every upstream principal's permissions |
| T2 Anti-Truncation | `InvT2_NoTruncation` | Non-ambient (`require_delegation`) principals and principals holding open delegation obligations cannot bypass them via direct calls |
| T3 Taint Monotonicity | `InvT3_TaintMonotonicity` | Confidentiality and integrity labels only grow along data flows and survive restarts, log pruning, and bundle rollbacks |
| T4 Robust Declassification & Endorsement | `InvT4_RobustDeclassification` | Every declassify/endorse transition satisfies kernel provenance cleanliness, non-self/non-ambient approver, and direct-role or verified one-time `Release Approval` authority (never inherited via `RoleParents`) |
| T5 Sink Noninterference | `InvT5_SinkNoninterference` | Lockstep self-composition ensures secrets never leak to sinks whose white-box `Clear` set excludes `secret:env` (including `vault` under `gen = 1` lockdown) |
| T6 Snapshot Rollback Preservation | `InvT6_SnapshotRollbackPreservesState` | Bundle publication (`gen: 0 -> 1`) and rollback (`gen: 1 -> 0`) switch policy/registry config without resetting object versions, consumed `Release Approval` nonces, `(agent, epoch, channel)` bit budgets, or revoked delegation credentials |

Additional auxiliary invariants (`TypeOK` and `InvLockstep`) verify state well-formedness and lockstep alignment. Negated witness assertions at the bottom of `DboxDelegIfc.tla` confirm that every critical execution path—including standalone one-time `Release Approval` declassification without direct redactor role (`NotReachApprovalDeclassify`) and `Snapshot_v` rollback (`NotReachSnapshotRollback`)—is reachable rather than vacuously true.

## Reproducing with TLC

Requires Java 11+ and `tla2tools.jar` from [TLA+ Releases](https://github.com/tlaplus/tlaplus/releases). Run from `formal/`:

```bash
# 1. Syntax and semantic check (SANY)
java -cp tla2tools.jar tla2sany.SANY DboxDelegIfc.tla

# 2. Exhaustive bounded model check
java -XX:+UseParallelGC -Xmx4g -cp tla2tools.jar tlc2.TLC \
    -config DboxDelegIfc.cfg -workers auto -deadlock -cleanup DboxDelegIfc.tla

# 3. Multi-task sensitivity bounded model check
java -XX:+UseParallelGC -Xmx4g -cp tla2tools.jar tlc2.TLC \
    -config DboxDelegIfc_Sensitivity.cfg -workers auto -deadlock -cleanup DboxDelegIfc.tla
```

### Recorded TLC Baseline Summary

Primary configuration constants (`DboxDelegIfc.cfg`): `MaxHops = 3`, `MaxFanout = 1`, `MaxEpoch = 1`, `MaxBits = 2`, `MaxLog = 3`, `MaxSteps = 5`.

Recorded primary check (TLC2, Java 17, 8 workers; re-run `python3 bench/formal_verify.py --mode live` with `tla2tools.jar` to refresh live counts after spec updates):

```text
Model checking completed. No error has been found.
1,293,784 states generated, 178,802 distinct states found, 0 states left on queue
The depth of the complete state graph search is 6.
based on the actual fingerprints: val = 5.4E-9
Finished in 01min 09s
```

Reachability witnesses (`VIEW WitnessView`, negated invariants expected to be violated):

| Witness | Path Exercised | Result | Steps | Elapsed |
|---|---|---|---:|---:|
| `NotReachExec` | Direct `shell:exec` sink reachability | Violated (reachable) | 1 | 0.4s |
| `NotReachDelete` | Direct `fs:delete` sink reachability | Violated (reachable) | 1 | 0.4s |
| `NotReachMcp` | `mcp:call` sink and `untrusted:mcp` tainting | Violated (reachable) | 1 | 0.4s |
| `NotReachWeb` | Unclassified `http:request` web sink | Violated (reachable) | 1 | 0.4s |
| `NotReachVaultSecret` | Cleared `secret:env` flow to `res:vault` in `gen = 0` | Violated (reachable) | 2 | 0.5s |
| `NotReachMultiHopTrunc` | 3-hop obligation-enforced sink delivery (`root -> a1 -> a2 -> a3`) | Violated (reachable) | 5 | 1.8s |
| `NotReachFileRelay` | Cross-agent secret relay through `SharedStores` (`o2`) | Violated (reachable) | 3 | 0.6s |
| `NotReachTypedChannelCap` | Typed channel `(agent, epoch, channel)` bit-budget overflow | Violated (reachable) | 3 | 0.6s |
| `NotReachDeclassify` | Role-based `taint:declassify` under `direct_roles` | Violated (reachable) | 1 | 0.4s |
| `NotReachEndorse` | Role-based `taint:endorse` clearing `untrusted:web` | Violated (reachable) | 1 | 0.4s |
| `NotReachRevoke` | Task closure revoking active delegation credentials | Violated (reachable) | 2 | 0.5s |
| `NotReachApprovalDeclassify` | Standalone `Release Approval` (`nonce = 1`) in `gen = 1` without direct `env-redactor` role | Violated (reachable) | 2 | 0.5s |
| `NotReachSnapshotRollback` | `PublishBundle` (`gen: 0 -> 1`) followed by `RollbackBundle` (`gen: 1 -> 0`) | Violated (reachable) | 2 | 0.5s |

## Scope, Abstractions & Complementarity

The TLA+ model verifies bounded sequential state-machine semantics under standard cryptographic unforgeability and modeled propagation channels. Intentional model abstractions:

- `PeerMap` is retained as a declarative Registry domain placeholder (`none` for modeled external hosts); peer-endpoint host canonicalization and deduplication are verified in `dbox-proto` unit tests.
- `ConfClassOf` / `IntegClassOf` act as identity over the model's already class-normalized tags (`secret:env`, `untrusted:web`, `untrusted:mcp`); hierarchical tag projection (`secret:env:prod -> secret:env`) is verified in `dbox-proto` and `grimsel-analyzer`.
- `Commit` models synchronous durable persistence, so `CrashRestart` preserves committed `Durable` state; torn-write / cutpoint fault injection is verified by `bench/driver` (`ifc-fault`) and `dbox-server` crash-recovery tests.
- `Endorse` clears integrity defects completely (`to_integ = {}`) in the bounded model while allowing a clean independent approver outside provenance to endorse a tainted producer's output; partial endorsement monotonicity (`to_integ ⊆ from_integ`, `to_conf == from_conf`) is enforced by `dbox-server` Step 3 kernel invariants and tested in Rust.
- `PolicyDelegatedReadAllowed` enforces `ctx.res_conf = {}` in the bounded model; fine-grained per-token `clearance` projection into `context.dbox.delegation.clearance` and `origin_group` workspace defaulting in upstream `Cedar_nt` checks are enforced in `dbox-server` and Cedar schema v2.1.0, and verified by `delegated_read_bounded_clearance_parity_with_formal_spec`.
- `RequireDelegation[a3] = TRUE` models strict non-ambient enforcement on the service principal `a3` to exercise T2/T4 non-ambient checks; turnkey single-host `deploy/dbox-server/registry.toml` sets `require_delegation = false` for the local `dbox-redactor` daemon.

## Model Coverage Matrix

| Contract / Security Property | TLA+ Spec (`DboxDelegIfc.tla`) | Runtime Enforcement & Rust Parity Tests (`dbox-proto` / `dbox-server`) | Static Verification (`grimsel-analyzer`) |
|---|---|---|---|
| T1 Delegation Attenuation & `origin_group` | Modeled (`InvT1_DelegationAttenuation`, `ChainPermOk`) | Chained-HMAC attenuation, `Cedar_nt` upstream evaluation, `origin_group` binding & defaulting (`deleg.rs`, `pdp.rs`) | Schema-checked delegation scopes & rules |
| T2 Anti-Truncation (non-ambient & obligations) | Modeled (`InvT2_NoTruncation`) | `require_delegation` key/registry enforcement & obligation tracking (`deleg.rs`, `pdp.rs`) | Static policy & registry consistency checks |
| T3 Taint Monotonicity & Recovery | Modeled (`InvT3_TaintMonotonicity`, `CrashRestart`, `PruneLog`) | Dual `(C, D)` lattice, active-task union, shared stores, typed channels, durable sharded recovery (`taint.rs`) | Perimeter & symbolic IFC checks |
| T4 Robust Declassification & Endorsement | Modeled (`InvT4_RobustDeclassification`, full clear on endorse) | Provenance separation, pre-send message binding & provenance persistence, one-time HMAC `Release Approval`, partial endorsement monotonicity (`taint.rs`, `pdp.rs`) | `DboxTransition` schema & preset guard verification |
| T5 Sink Noninterference & Lockdown Clearance | Modeled (`InvT5_SinkNoninterference`, `ClearAt`) | White-box positive set-inclusion rules over `payload_*_classes` and `res_tags` (`pdp.rs`, `schema.rs`) | Symbolic noninterference / `perimeter` & `analyze` (`cvc5`) |
| T6 Snapshot Rollback State Preservation | Modeled (`InvT6_SnapshotRollbackPreservesState`) | Atomic bundle swap/rollback + CAS generation preconditions preserving versions, nonces, budgets, revocations (`engine.rs`, `pdp.rs`) | Canonical bundle hash & version verification |
| Bounded `DelegationToken.clearance` on Delegated Reads | Abstracted (`PolicyDelegatedReadAllowed`: `ctx.res_conf = {}`) | Kernel `clearance_ok` check + `context.dbox.delegation.clearance` projection (`deleg.rs`, parity test `delegated_read_bounded_clearance_parity_with_formal_spec`) | Cedar schema v2.1.0 (`DboxDelegation.clearance?`) |
| File Completion Review Lifecycle (`operation:review_status`) | Outside bounded TLA+ state machine | Durable `FileCompletionStore` (`Pending` / `Ready` / `Clean` / `Scanning` / `Approved` / `Rejected` / `Superseded` / `Error`), `ready_count`, and `.dw` `operation:review_status` gate (`completions.rs`, `pdp.rs`) | Cedar schema v2.1.0 (`action "operation:review_status"`) |
| Hierarchical Tags, Wildcard Fallbacks & Role Declarations | Abstracted (normalized class tags, fixed principals) | `parse_and_validate_resource_tags`, `project_label_classes`, exact-first wildcard fallback, undeclared-role warnings & `compile_strict` (`dbox-proto/src/registry.rs`, `layered.rs`) | Registry-policy consistency & attribution checks |

Implementation-level concerns—glob intersection, HMAC verification, wall-clock expiry, persistence faults, policy-to-registry validation, and full HTTP/MCP proxy integration—are covered by `grimsel-analyzer` (SymCC + `cvc5`) and the Rust test suites.

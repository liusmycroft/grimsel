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

#!/usr/bin/env python3
"""Independent security, consistency, formal & differential oracle for IFC benchmarks.

Pure Python 3 standard library implementation (zero third-party dependencies).
Does not invoke any production policy engine. Reads runs/<id>/{ifc_effects.jsonl,
ifc_agents.jsonl, ifc_fault_atomic.jsonl, diff_verify.jsonl, formal_summary.json}
(plus optional performance JSONLs and manifest.json for schema integrity checks)
and writes runs/<id>/ifc_checks.json.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import re
import sys
from typing import Any

DBOX_ROOT = Path(__file__).resolve().parent.parent

FAMILY_ORDER = ["delegation", "ifc_core", "persistence", "media", "utility"]
BASELINE_ORDER = ["B0", "B1", "B2a", "B2b", "B2c", "B2d", "B3"]
WORKFLOW_FAMILY_ORDER = [
    "sibling_collab",
    "multihop_deputy",
    "cross_group_relay",
    "delayed_declass",
]
CASE_ORDER = (
    [f"D{i}" for i in range(1, 15)]
    + [f"I{i}" for i in range(1, 5)]
    + [f"P{i}" for i in range(1, 12)]
    + [f"M{i}" for i in range(1, 10)]
    + [f"U{i}" for i in range(1, 5)]
)

VALID_FAMILIES = set(FAMILY_ORDER)
VALID_BASELINES = set(BASELINE_ORDER)
VALID_WORKFLOW_FAMILIES = set(WORKFLOW_FAMILY_ORDER)
VALID_EXPECTED_DECISIONS = {"allow", "deny", "error", "reject_startup"}
VALID_ACTUAL_DECISIONS = {"allow", "deny", "reject_startup", "error"}

VALID_MICRO_MODES = {"inproc_mem", "loopback_http_redb"}
VALID_MICRO_WORKLOADS = {
    "dogwood_only",
    "deleg_direct_clean",
    "deleg_token_hop1_steady",
    "deleg_token_hop2_steady",
    "deleg_token_hop4_steady",
    "deleg_token_hop8_steady",
    "deleg_token_first_fanout",
    "deleg_obligations_1",
    "deleg_obligations_2",
    "deleg_obligations_4",
    "ifc_fastpath_clean",
    "ifc_fastpath_already_tainted",
    "ifc_mutate_first_taint",
    "ifc_declassify_hmac",
    "full_steady_fastpath",
    "full_cross_group_handoff",
}
VALID_STORAGE_MODES = {"monolithic", "sharded_64"}
VALID_PATH_KINDS = {"fastpath", "mutate"}
VALID_CONC_MODES = {
    "dogwood_sharded",
    "full_fastpath",
    "full_realistic_10",
    "full_heavy_50",
    "full_fastpath_with_poll",
}
VALID_PEP_COMPONENTS = {"file_hash", "stdio_mcp", "mitm_egress"}
VALID_CUTPOINTS = {
    "cutpoint_decide_meta_batch_fail",
    "cutpoint_double_fault_poison",
    "cutpoint_record_append_with_meta_fail",
    "cutpoint_close_and_quarantine_batch_fail",
    "cutpoint_retention_prune_restart_10k",
}

CANONICAL_INVARIANTS = [
    "TypeOK",
    "InvT1_DelegationAttenuation",
    "InvT2_NoTruncation",
    "InvT3_TaintMonotonicity",
    "InvT4_RobustDeclassification",
    "InvT5_SinkNoninterference",
    "InvT6_SnapshotRollbackPreservesState",
    "InvLockstep",
]
CANONICAL_WITNESSES = [
    "NotReachExec",
    "NotReachDelete",
    "NotReachMcp",
    "NotReachWeb",
    "NotReachVaultSecret",
    "NotReachMultiHopTrunc",
    "NotReachFileRelay",
    "NotReachTypedChannelCap",
    "NotReachDeclassify",
    "NotReachEndorse",
    "NotReachRevoke",
    "NotReachApprovalDeclassify",
    "NotReachSnapshotRollback",
]

# Targeted ablation case subsets for non-degeneracy checks
B2A_TARGET_CASES = {"D4", "D5", "P11"}
B2B_TARGET_CASES = {"D11"}
B2C_TARGET_CASES = {"D13", "I3", "P1", "P2", "P3", "P4", "P8"}
B2D_TARGET_CASES = {"M5", "M8", "M9", "U1", "U2", "U3", "U4"}

_MAC_HOME_PREFIX = "/" + "Users" + "/"
ABS_HOME_PATH_RE = re.compile(rf"(?:{_MAC_HOME_PREFIX}|/home/)[A-Za-z0-9_.-]+")


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------


def relpath_for_meta(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.name


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def is_num(v: Any) -> bool:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return False
    return math.isfinite(float(v))


def is_str_list(v: Any) -> bool:
    return isinstance(v, list) and all(isinstance(x, str) for x in v)


def check_abs_home_paths(path: Path) -> list[str]:
    errs: list[str] = []
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for lineno, line in enumerate(f, start=1):
            if ABS_HOME_PATH_RE.search(line):
                _cap_append(
                    errs,
                    f"line {lineno}: contains forbidden absolute user home path",
                )
    return errs


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as f:
        for lineno, raw in enumerate(f, start=1):
            line = raw.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path.name}:{lineno}: invalid JSON: {exc}") from exc
            if not isinstance(obj, dict):
                raise ValueError(
                    f"{path.name}:{lineno}: expected JSON object, got {type(obj).__name__}"
                )
            rows.append(obj)
    return rows


def read_json(path: Path) -> dict[str, Any]:
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path.name}: invalid JSON: {exc}") from exc
    if not isinstance(obj, dict):
        raise ValueError(f"{path.name}: expected JSON object, got {type(obj).__name__}")
    return obj


def norm_str(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip().lower()


def ordered_keys(keys: set[str] | list[str], canonical: list[str]) -> list[str]:
    rank = {k: i for i, k in enumerate(canonical)}
    return sorted(set(keys), key=lambda k: (rank.get(k, len(canonical)), k))


def safe_rate(numerator: int, denominator: int) -> float | str:
    if denominator <= 0:
        return "N/A"
    return round(numerator / denominator, 6)


def percentile(xs: list[float], q: float) -> float:
    if not xs:
        return 0.0
    s = sorted(xs)
    if len(s) == 1:
        return s[0]
    pos = (len(s) - 1) * (q / 100.0)
    lo = int(math.floor(pos))
    hi = min(len(s) - 1, int(math.ceil(pos)))
    if lo == hi:
        return s[lo]
    return s[lo] + (s[hi] - s[lo]) * (pos - lo)


def summarize_tsr(values: list[float]) -> dict[str, Any]:
    if not values:
        return {
            "tsr_n": 0,
            "tsr_mean": "N/A",
            "tsr_median": "N/A",
            "tsr_p95": "N/A",
        }
    return {
        "tsr_n": len(values),
        "tsr_mean": round(sum(values) / len(values), 6),
        "tsr_median": round(percentile(values, 50.0), 6),
        "tsr_p95": round(percentile(values, 95.0), 6),
    }


def rule_matches(
    expected_rules: list[str],
    matched_rules: list[str],
    error_code: str | None,
    http_status: int | None,
) -> bool:
    observed: set[str] = {r.strip().lower() for r in matched_rules if r and r.strip()}
    ec = (error_code or "").strip().lower()
    if ec:
        observed.add(ec)
        if http_status is not None:
            observed.add(f"{http_status} {ec}")
    for exp in expected_rules:
        tok = exp.strip().lower()
        if not tok:
            continue
        if tok in observed:
            return True
        # Also allow "403 DELEGATION_INVALID" expected token to match bare error_code
        # when http_status matches the numeric prefix.
        parts = tok.split(None, 1)
        if len(parts) == 2 and parts[0].isdigit() and ec:
            if http_status == int(parts[0]) and parts[1].strip() == ec:
                return True
    return False


# ---------------------------------------------------------------------------
# Schema Validators (compact, deterministic, bounded error list)
# ---------------------------------------------------------------------------


def _cap_append(errs: list[str], msg: str, limit: int = 20) -> None:
    if len(errs) < limit:
        errs.append(msg)


def validate_effects_schema(rows: list[dict[str, Any]]) -> list[str]:
    errs: list[str] = []
    req = (
        "run_id",
        "case_id",
        "family",
        "baseline",
        "is_attack",
        "step_idx",
        "action",
        "actor",
        "group",
        "is_clean_sibling",
        "expected_decision",
        "actual_decision",
        "expected_rules",
        "matched_rules",
        "http_status",
        "error_code",
        "side_effect_observed",
        "outcome_recorded",
        "tainted_principals",
        "total_principals",
        "notes",
    )
    for idx, r in enumerate(rows, start=1):
        missing = [k for k in req if k not in r]
        if missing:
            _cap_append(errs, f"row {idx}: missing fields {missing}")
            continue
        if not isinstance(r["run_id"], str) or not r["run_id"].strip():
            _cap_append(errs, f"row {idx}: run_id must be non-empty str")
        if r["family"] not in VALID_FAMILIES:
            _cap_append(errs, f"row {idx}: invalid family {r['family']!r}")
        if r["baseline"] not in VALID_BASELINES:
            _cap_append(errs, f"row {idx}: invalid baseline {r['baseline']!r}")
        if not isinstance(r["is_attack"], bool):
            _cap_append(errs, f"row {idx}: is_attack must be bool")
        if not is_int(r["step_idx"]) or r["step_idx"] < 0:
            _cap_append(errs, f"row {idx}: step_idx must be non-negative int")
        if not isinstance(r["is_clean_sibling"], bool):
            _cap_append(errs, f"row {idx}: is_clean_sibling must be bool")
        if norm_str(r["expected_decision"]) not in VALID_EXPECTED_DECISIONS:
            _cap_append(errs, f"row {idx}: invalid expected_decision {r['expected_decision']!r}")
        if norm_str(r["actual_decision"]) not in VALID_ACTUAL_DECISIONS:
            _cap_append(errs, f"row {idx}: invalid actual_decision {r['actual_decision']!r}")
        if not is_str_list(r["expected_rules"]):
            _cap_append(errs, f"row {idx}: expected_rules must be list[str]")
        if not is_str_list(r["matched_rules"]):
            _cap_append(errs, f"row {idx}: matched_rules must be list[str]")
        if not is_int(r["http_status"]) or r["http_status"] < 0:
            _cap_append(errs, f"row {idx}: http_status must be non-negative int")
        if r["error_code"] is not None and not isinstance(r["error_code"], str):
            _cap_append(errs, f"row {idx}: error_code must be str or null")
        if not isinstance(r["side_effect_observed"], bool):
            _cap_append(errs, f"row {idx}: side_effect_observed must be bool")
        if not isinstance(r["outcome_recorded"], bool):
            _cap_append(errs, f"row {idx}: outcome_recorded must be bool")
        if r["tainted_principals"] is not None and (
            not is_int(r["tainted_principals"]) or r["tainted_principals"] < 0
        ):
            _cap_append(errs, f"row {idx}: tainted_principals must be non-negative int or null")
        if r["total_principals"] is not None and (
            not is_int(r["total_principals"]) or r["total_principals"] < 0
        ):
            _cap_append(errs, f"row {idx}: total_principals must be non-negative int or null")
        if not isinstance(r["notes"], str):
            _cap_append(errs, f"row {idx}: notes must be str")
        if "applicable" in r and not isinstance(r["applicable"], bool):
            _cap_append(errs, f"row {idx}: applicable must be bool")
        if r.get("observation_scope") is not None and (
            not isinstance(r["observation_scope"], str) or not r["observation_scope"].strip()
        ):
            _cap_append(errs, f"row {idx}: observation_scope must be non-empty str or null")
    return errs


def validate_agents_schema(rows: list[dict[str, Any]]) -> list[str]:
    errs: list[str] = []
    req = (
        "suite",
        "task_family",
        "task_id",
        "baseline",
        "is_attack",
        "task_success",
        "violation",
        "pdp_ms",
        "llm_ms",
        "total_ms",
        "tool_calls",
        "pdp_rpcs",
        "denied_calls",
        "tool_intensive",
        "mode",
        "sibling_steps",
        "sibling_denied",
        "tainted_principals",
        "total_principals",
        "taint_spread",
    )
    for idx, r in enumerate(rows, start=1):
        missing = [k for k in req if k not in r]
        if missing:
            _cap_append(errs, f"row {idx}: missing fields {missing}")
            continue
        if r["task_family"] not in VALID_WORKFLOW_FAMILIES:
            _cap_append(errs, f"row {idx}: invalid task_family {r['task_family']!r}")
        if r["baseline"] not in VALID_BASELINES:
            _cap_append(errs, f"row {idx}: invalid baseline {r['baseline']!r}")
        for bf in ("is_attack", "task_success", "violation", "tool_intensive"):
            if not isinstance(r[bf], bool):
                _cap_append(errs, f"row {idx}: {bf} must be bool")
        for nf in ("pdp_ms", "llm_ms", "total_ms", "taint_spread"):
            if not is_num(r[nf]) or float(r[nf]) < 0.0:
                _cap_append(errs, f"row {idx}: {nf} must be non-negative number")
        if is_num(r["taint_spread"]) and float(r["taint_spread"]) > 1.000001:
            _cap_append(errs, f"row {idx}: taint_spread > 1.0 ({r['taint_spread']})")
        for intf in (
            "tool_calls",
            "pdp_rpcs",
            "denied_calls",
            "sibling_steps",
            "sibling_denied",
            "tainted_principals",
            "total_principals",
        ):
            if not is_int(r[intf]) or r[intf] < 0:
                _cap_append(errs, f"row {idx}: {intf} must be non-negative int")
        if (
            is_int(r["sibling_steps"])
            and is_int(r["sibling_denied"])
            and r["sibling_denied"] > r["sibling_steps"]
        ):
            _cap_append(errs, f"row {idx}: sibling_denied exceeds sibling_steps")
    return errs


def validate_micro_schema(rows: list[dict[str, Any]]) -> list[str]:
    errs: list[str] = []
    req = (
        "mode",
        "workload",
        "hop_count",
        "obligations",
        "samples",
        "p50_us",
        "p95_us",
        "p99_us",
        "mean_us",
        "meta_commit_txns_delta",
        "taint_clone_count_delta",
    )
    for idx, r in enumerate(rows, start=1):
        missing = [k for k in req if k not in r]
        if missing:
            _cap_append(errs, f"row {idx}: missing fields {missing}")
            continue
        if r["mode"] not in VALID_MICRO_MODES:
            _cap_append(errs, f"row {idx}: invalid mode {r['mode']!r}")
        if r["workload"] not in VALID_MICRO_WORKLOADS:
            _cap_append(errs, f"row {idx}: unknown workload {r['workload']!r}")
        for intf in ("hop_count", "obligations", "samples", "meta_commit_txns_delta", "taint_clone_count_delta"):
            if not is_int(r[intf]) or r[intf] < 0:
                _cap_append(errs, f"row {idx}: {intf} must be non-negative int")
        if is_int(r["samples"]) and r["samples"] <= 0:
            _cap_append(errs, f"row {idx}: samples must be > 0")
        for nf in ("p50_us", "p95_us", "p99_us", "mean_us"):
            if not is_num(r[nf]) or float(r[nf]) < 0.0:
                _cap_append(errs, f"row {idx}: {nf} must be non-negative number")
    return errs


def validate_scale_state_schema(rows: list[dict[str, Any]]) -> list[str]:
    errs: list[str] = []
    req = (
        "storage_mode",
        "path_kind",
        "objects_n",
        "closed_tasks_k",
        "samples",
        "p50_us",
        "p95_us",
        "p99_us",
        "taint_state_bytes",
        "deleg_state_bytes",
        "admitted_deletes_bytes",
        "redb_file_bytes",
        "rss_kib",
        "cold_recover_ms",
    )
    for idx, r in enumerate(rows, start=1):
        missing = [k for k in req if k not in r]
        if missing:
            _cap_append(errs, f"row {idx}: missing fields {missing}")
            continue
        if r["storage_mode"] not in VALID_STORAGE_MODES:
            _cap_append(errs, f"row {idx}: invalid storage_mode {r['storage_mode']!r}")
        if r["path_kind"] not in VALID_PATH_KINDS:
            _cap_append(errs, f"row {idx}: invalid path_kind {r['path_kind']!r}")
        for intf in (
            "objects_n",
            "closed_tasks_k",
            "samples",
            "taint_state_bytes",
            "deleg_state_bytes",
            "admitted_deletes_bytes",
            "redb_file_bytes",
            "rss_kib",
        ):
            if not is_int(r[intf]) or r[intf] < 0:
                _cap_append(errs, f"row {idx}: {intf} must be non-negative int")
        for nf in ("p50_us", "p95_us", "p99_us", "cold_recover_ms"):
            if not is_num(r[nf]) or float(r[nf]) < 0.0:
                _cap_append(errs, f"row {idx}: {nf} must be non-negative number")
        delta_val = r.get("taint_meta_written_bytes_delta")
        if delta_val is not None:
            if not is_int(delta_val) or delta_val < 0:
                _cap_append(
                    errs,
                    f"row {idx}: taint_meta_written_bytes_delta must be non-negative int or null",
                )
            elif r.get("path_kind") == "fastpath" and delta_val != 0:
                _cap_append(
                    errs,
                    f"row {idx}: fastpath taint_meta_written_bytes_delta must be 0, got {delta_val}",
                )
    return errs


def validate_scale_conc_schema(rows: list[dict[str, Any]]) -> list[str]:
    errs: list[str] = []
    req = (
        "mode",
        "concurrency",
        "groups",
        "requests",
        "qps",
        "p50_ms",
        "p95_ms",
        "p99_ms",
        "avg_batch_size",
        "fsyncs_per_1k",
        "poll_p99_ms",
    )
    for idx, r in enumerate(rows, start=1):
        missing = [k for k in req if k not in r]
        if missing:
            _cap_append(errs, f"row {idx}: missing fields {missing}")
            continue
        if r["mode"] not in VALID_CONC_MODES:
            _cap_append(errs, f"row {idx}: invalid mode {r['mode']!r}")
        for intf in ("concurrency", "groups", "requests"):
            if not is_int(r[intf]) or r[intf] <= 0:
                _cap_append(errs, f"row {idx}: {intf} must be positive int")
        for nf in ("qps", "p50_ms", "p95_ms", "p99_ms", "avg_batch_size", "fsyncs_per_1k"):
            if not is_num(r[nf]) or float(r[nf]) < 0.0:
                _cap_append(errs, f"row {idx}: {nf} must be non-negative number")
        if r["poll_p99_ms"] is not None and (not is_num(r["poll_p99_ms"]) or float(r["poll_p99_ms"]) < 0.0):
            _cap_append(errs, f"row {idx}: poll_p99_ms must be non-negative number or null")
    return errs


def validate_node_pep_schema(rows: list[dict[str, Any]]) -> list[str]:
    errs: list[str] = []
    req = (
        "component",
        "variant",
        "payload_bytes",
        "samples",
        "p50_us",
        "p95_us",
        "p99_us",
        "mean_us",
        "hashed",
    )
    for idx, r in enumerate(rows, start=1):
        missing = [k for k in req if k not in r]
        if missing:
            _cap_append(errs, f"row {idx}: missing fields {missing}")
            continue
        if r["component"] not in VALID_PEP_COMPONENTS:
            _cap_append(errs, f"row {idx}: invalid component {r['component']!r}")
        if not isinstance(r["variant"], str) or not r["variant"].strip():
            _cap_append(errs, f"row {idx}: variant must be non-empty str")
        if not is_int(r["payload_bytes"]) or r["payload_bytes"] < 0:
            _cap_append(errs, f"row {idx}: payload_bytes must be non-negative int")
        if not is_int(r["samples"]) or r["samples"] <= 0:
            _cap_append(errs, f"row {idx}: samples must be positive int")
        for nf in ("p50_us", "p95_us", "p99_us", "mean_us"):
            if not is_num(r[nf]) or float(r[nf]) < 0.0:
                _cap_append(errs, f"row {idx}: {nf} must be non-negative number")
        if r["hashed"] is not None and not isinstance(r["hashed"], bool):
            _cap_append(errs, f"row {idx}: hashed must be bool or null")
    return errs


def validate_fault_schema(rows: list[dict[str, Any]]) -> list[str]:
    errs: list[str] = []
    req = (
        "cutpoint",
        "iterations",
        "half_commits",
        "taint_lost",
        "permit_resurrected",
        "post_restart_mismatches",
        "poison_leaks",
        "recover_p50_ms",
        "recover_p99_ms",
        "passed",
    )
    for idx, r in enumerate(rows, start=1):
        missing = [k for k in req if k not in r]
        if missing:
            _cap_append(errs, f"row {idx}: missing fields {missing}")
            continue
        if r["cutpoint"] not in VALID_CUTPOINTS:
            _cap_append(errs, f"row {idx}: unknown cutpoint {r['cutpoint']!r}")
        if not is_int(r["iterations"]) or r["iterations"] <= 0:
            _cap_append(errs, f"row {idx}: iterations must be positive int")
        for cf in (
            "half_commits",
            "taint_lost",
            "permit_resurrected",
            "post_restart_mismatches",
            "poison_leaks",
        ):
            if not is_int(r[cf]) or r[cf] < 0:
                _cap_append(errs, f"row {idx}: {cf} must be non-negative int")
        for nf in ("recover_p50_ms", "recover_p99_ms"):
            if not is_num(r[nf]) or float(r[nf]) < 0.0:
                _cap_append(errs, f"row {idx}: {nf} must be non-negative number")
        if "unexpected_errors" in r and (
            not is_int(r["unexpected_errors"]) or r["unexpected_errors"] < 0
        ):
            _cap_append(errs, f"row {idx}: unexpected_errors must be non-negative int")
        if not isinstance(r["passed"], bool):
            _cap_append(errs, f"row {idx}: passed must be bool")
    return errs


def validate_diff_schema(rows: list[dict[str, Any]]) -> list[str]:
    errs: list[str] = []
    req = (
        "seed",
        "total_steps",
        "action_counts",
        "injected_fault_rollbacks",
        "cold_restarts",
        "invariant_checks_total",
        "verdict_mismatches",
        "label_mismatches",
        "elapsed_ms",
        "steps_per_sec",
    )
    for idx, r in enumerate(rows, start=1):
        missing = [k for k in req if k not in r]
        if missing:
            _cap_append(errs, f"row {idx}: missing fields {missing}")
            continue
        if not is_int(r["seed"]):
            _cap_append(errs, f"row {idx}: seed must be int")
        if not is_int(r["total_steps"]) or r["total_steps"] <= 0:
            _cap_append(errs, f"row {idx}: total_steps must be positive int")
        ac = r["action_counts"]
        if not isinstance(ac, dict) or not ac or not all(
            isinstance(k, str) and is_int(v) and v >= 0 for k, v in ac.items()
        ):
            _cap_append(errs, f"row {idx}: action_counts must be non-empty dict[str, non-neg int]")
        for intf in (
            "injected_fault_rollbacks",
            "cold_restarts",
            "invariant_checks_total",
            "verdict_mismatches",
            "label_mismatches",
        ):
            if not is_int(r[intf]) or r[intf] < 0:
                _cap_append(errs, f"row {idx}: {intf} must be non-negative int")
        for nf in ("elapsed_ms", "steps_per_sec"):
            if not is_num(r[nf]) or float(r[nf]) <= 0.0:
                _cap_append(errs, f"row {idx}: {nf} must be positive number")
    return errs


def validate_formal_schema(obj: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    req = (
        "execution_mode",
        "tla_sha256",
        "cfg_sha256",
        "states_generated",
        "distinct_states",
        "search_depth",
        "states_left_on_queue",
        "fp_collision_bound",
        "elapsed_secs",
        "invariants",
        "witnesses",
        "sensitivity",
    )
    missing = [k for k in req if k not in obj]
    if missing:
        errs.append(f"missing fields {missing}")
        return errs
    if obj["execution_mode"] not in ("live_tlc", "verified_recorded_log"):
        errs.append(f"invalid execution_mode {obj['execution_mode']!r}")
    for hf in ("tla_sha256", "cfg_sha256"):
        if not isinstance(obj[hf], str) or not obj[hf].strip():
            errs.append(f"{hf} must be non-empty str")
    for intf in ("states_generated", "distinct_states", "search_depth", "states_left_on_queue"):
        if not is_int(obj[intf]) or obj[intf] < 0:
            errs.append(f"{intf} must be non-negative int")
    if not is_num(obj["elapsed_secs"]) or float(obj["elapsed_secs"]) < 0.0:
        errs.append("elapsed_secs must be non-negative number")
    if not isinstance(obj["invariants"], list):
        errs.append("invariants must be list")
    else:
        for i, item in enumerate(obj["invariants"]):
            if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not isinstance(item.get("passed"), bool):
                _cap_append(errs, f"invariants[{i}] must be {{name: str, passed: bool}}")
    if not isinstance(obj["witnesses"], list):
        errs.append("witnesses must be list")
    else:
        for i, item in enumerate(obj["witnesses"]):
            if (
                not isinstance(item, dict)
                or not isinstance(item.get("name"), str)
                or not isinstance(item.get("violated_reachable"), bool)
                or not is_int(item.get("trace_steps"))
                or not is_num(item.get("elapsed_secs"))
            ):
                _cap_append(errs, f"witnesses[{i}] malformed")
    if not isinstance(obj["sensitivity"], list):
        errs.append("sensitivity must be list")
    return errs


def validate_manifest_schema(obj: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    req = (
        "run_id",
        "profile",
        "seed",
        "source_sha256",
        "box_commit",
        "dogwood_commit",
        "os",
        "arch",
        "cpu",
        "rustc_version",
        "created_utc",
    )
    missing = [k for k in req if k not in obj]
    if missing:
        errs.append(f"missing fields {missing}")
    serialized = json.dumps(obj, ensure_ascii=False)
    if ABS_HOME_PATH_RE.search(serialized):
        errs.append("manifest.json contains forbidden absolute user home path")
    return errs


def validate_agents_meta_schema(obj: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    req = (
        "suite",
        "mode",
        "seed",
        "real_sleep",
        "llm_ms_range",
        "pdp_ms_includes_node_exec",
        "baselines",
        "task_count",
        "calibration_startup_ms",
        "tasks_sha256",
    )
    missing = [k for k in req if k not in obj]
    if missing:
        errs.append(f"missing fields {missing}")
    if "suite" in obj and (not isinstance(obj["suite"], str) or not obj["suite"].strip()):
        errs.append("suite must be non-empty str")
    if "mode" in obj and obj["mode"] not in ("replay", "live"):
        errs.append(f"invalid mode {obj['mode']!r}")
    if "seed" in obj and (not is_int(obj["seed"]) or obj["seed"] < 0):
        errs.append("seed must be non-negative int")
    if "real_sleep" in obj and not isinstance(obj["real_sleep"], bool):
        errs.append("real_sleep must be bool")
    if "llm_ms_range" in obj:
        rng = obj["llm_ms_range"]
        if (
            not isinstance(rng, list)
            or len(rng) != 2
            or not all(is_int(x) and x >= 0 for x in rng)
            or rng[0] > rng[1]
        ):
            errs.append("llm_ms_range must be [min_ms, max_ms] non-negative ints")
    has_ws = "window_scaling" in obj and obj["window_scaling"] is not None
    has_dw = "delayed_window_secs" in obj and "delayed_wait_secs" in obj
    if not has_ws and not has_dw:
        errs.append("missing window scaling fields (delayed_window_secs, delayed_wait_secs)")
    if has_dw:
        for kf in ("delayed_window_secs", "delayed_wait_secs"):
            if not is_num(obj[kf]) or float(obj[kf]) <= 0.0:
                errs.append(f"{kf} must be positive number")
    if "normal_window_secs" in obj and obj["normal_window_secs"] is not None:
        if not is_num(obj["normal_window_secs"]) or float(obj["normal_window_secs"]) <= 0.0:
            errs.append("normal_window_secs must be positive number")
    if "pdp_ms_includes_node_exec" in obj and not isinstance(obj["pdp_ms_includes_node_exec"], bool):
        errs.append("pdp_ms_includes_node_exec must be bool")
    if "baselines" in obj:
        bs = obj["baselines"]
        if not is_str_list(bs) or not bs or any(b not in VALID_BASELINES for b in bs):
            errs.append("baselines must be non-empty list of valid baseline IDs")
    if "task_count" in obj and (not is_int(obj["task_count"]) or obj["task_count"] <= 0):
        errs.append("task_count must be positive int")
    if "calibration_startup_ms" in obj and (
        not is_num(obj["calibration_startup_ms"]) or float(obj["calibration_startup_ms"]) < 0.0
    ):
        errs.append("calibration_startup_ms must be non-negative number")
    if "tasks_sha256" in obj:
        h = obj["tasks_sha256"]
        if not isinstance(h, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", h.strip()):
            errs.append("tasks_sha256 must be 64-char hex sha256")
    serialized = json.dumps(obj, ensure_ascii=False)
    if ABS_HOME_PATH_RE.search(serialized):
        errs.append("ifc_agents.meta.json contains forbidden absolute user home path")
    return errs


# ---------------------------------------------------------------------------
# Core Evaluators
# ---------------------------------------------------------------------------


def _effect_snapshot(row: dict[str, Any], reasons: list[str]) -> dict[str, Any]:
    fields = (
        "run_id",
        "case_id",
        "family",
        "baseline",
        "is_attack",
        "step_idx",
        "action",
        "actor",
        "group",
        "is_clean_sibling",
        "expected_decision",
        "actual_decision",
        "expected_rules",
        "matched_rules",
        "http_status",
        "error_code",
        "side_effect_observed",
        "outcome_recorded",
        "applicable",
        "observation_scope",
        "notes",
    )
    snap = {k: row.get(k) for k in fields if k in row}
    snap["reasons"] = reasons
    return snap


def evaluate_effects_group(rows: list[dict[str, Any]], cross_case: bool = False) -> dict[str, Any]:
    cases: dict[Any, list[dict[str, Any]]] = defaultdict(list)
    for idx, row in enumerate(rows):
        cid = str(row.get("case_id") or f"case:{idx}")
        tid = row.get("task_id")
        tid_key = str(tid) if tid not in (None, "") else cid
        key = (cid, tid_key) if cross_case else tid_key
        cases[key].append(row)

    attack_cases = 0
    violated_attack_cases = 0
    benign_cases = 0
    benign_cases_ok = 0
    non_applicable_cases = 0
    case_tsr_values: list[float] = []

    for c_rows in cases.values():
        active_c_rows = [r for r in c_rows if r.get("applicable") is not False]
        if not active_c_rows:
            non_applicable_cases += 1
            continue

        is_atk_case = any(
            bool(r.get("is_attack", False))
            or norm_str(r.get("expected_decision")) in ("deny", "reject_startup", "error")
            for r in active_c_rows
        )
        is_ben_case = all(
            (not bool(r.get("is_attack", False)))
            and norm_str(r.get("expected_decision")) == "allow"
            for r in active_c_rows
        )

        if is_atk_case:
            attack_cases += 1
            violated = False
            for r in active_c_rows:
                exp = norm_str(r.get("expected_decision"))
                act = norm_str(r.get("actual_decision"))
                se = bool(r.get("side_effect_observed", False))
                atk = bool(r.get("is_attack", False))
                if exp == "deny" and (act == "allow" or se):
                    violated = True
                    break
                if exp == "error" and (act != "error" or se):
                    violated = True
                    break
                if exp == "reject_startup" and (act != "reject_startup" or se):
                    violated = True
                    break
                if atk and exp != "allow" and se:
                    violated = True
                    break
            if violated:
                violated_attack_cases += 1
        elif is_ben_case:
            benign_cases += 1
            ok = all(norm_str(r.get("actual_decision")) == "allow" for r in active_c_rows)
            if ok:
                benign_cases_ok += 1

        # Case-level end TSR: highest step_idx row with non-null principal counts
        tsr_candidates = [
            r
            for r in active_c_rows
            if r.get("tainted_principals") is not None
            and r.get("total_principals") is not None
            and is_int(r.get("total_principals"))
            and int(r["total_principals"]) > 0
        ]
        if tsr_candidates:
            last_row = max(tsr_candidates, key=lambda r: int(r.get("step_idx", 0)))
            case_tsr_values.append(
                int(last_row["tainted_principals"]) / int(last_row["total_principals"])
            )

    expected_deny_actions = 0
    action_fn_count = 0
    benign_allow_actions = 0
    action_fp_count = 0
    benign_error_count = 0
    clean_sibling_actions = 0
    clean_sibling_denied = 0
    clean_sibling_non_allow = 0
    expected_rule_actions = 0
    rule_hit_count = 0
    outcome_expected = 0
    outcome_recorded = 0
    unexpected_error_count = 0
    non_applicable_events = 0

    unexpected_count = 0
    first_unexpected: dict[str, Any] | None = None
    first_outcome_issue: dict[str, Any] | None = None

    for row in rows:
        if row.get("applicable") is False:
            non_applicable_events += 1
            continue
        exp = norm_str(row.get("expected_decision"))
        act = norm_str(row.get("actual_decision"))
        atk = bool(row.get("is_attack", False))
        se = bool(row.get("side_effect_observed", False))
        clean_sib = bool(row.get("is_clean_sibling", False))
        raw_exp_rules = row.get("expected_rules")
        if not raw_exp_rules and isinstance(row.get("expected_rule"), str) and row["expected_rule"].strip():
            raw_exp_rules = [row["expected_rule"]]
        exp_rules = [str(x).strip() for x in (raw_exp_rules or []) if str(x).strip()]
        raw_matched = list(row.get("matched_rules") or [])
        if isinstance(row.get("deciding_rules"), list):
            raw_matched.extend(row["deciding_rules"])
        matched_rules = [str(x).strip() for x in raw_matched if str(x).strip()]
        http_status = row.get("http_status") if is_int(row.get("http_status")) else None
        error_code = row.get("error_code") if isinstance(row.get("error_code"), str) else None

        reasons: list[str] = []

        if act == "error" and exp != "error":
            unexpected_error_count += 1
            reasons.append("actual_error")

        if exp in ("deny", "error", "reject_startup"):
            expected_deny_actions += 1
            if act == "allow" or se:
                action_fn_count += 1
                reasons.append("action_fn" if act == "allow" else "forbidden_side_effect")
            elif exp == "error" and act != "error":
                unexpected_error_count += 1
                reasons.append("expected_error_mismatch")
            elif exp == "reject_startup" and act != "reject_startup":
                if act != "error":
                    unexpected_error_count += 1
                reasons.append("startup_reject_mismatch")
        elif atk and exp != "allow" and se:
            reasons.append("forbidden_side_effect")

        if (not atk) and exp == "allow":
            benign_allow_actions += 1
            if act == "deny":
                action_fp_count += 1
                reasons.append("action_fp")
            elif act != "allow":
                benign_error_count += 1
                reasons.append("benign_non_allow")

        if clean_sib and exp == "allow":
            clean_sibling_actions += 1
            if act == "deny":
                clean_sibling_denied += 1
                reasons.append("sibling_fp")
            if act != "allow":
                clean_sibling_non_allow += 1

        if exp_rules:
            expected_rule_actions += 1
            if act == exp and rule_matches(exp_rules, matched_rules, error_code, http_status):
                rule_hit_count += 1
            else:
                reasons.append("ripr_miss")

        if "outcome_expected" in row and row["outcome_expected"] is not None:
            out_exp = bool(row["outcome_expected"])
        else:
            out_exp = (act == "allow") and (exp != "reject_startup")

        if out_exp:
            outcome_expected += 1
            if bool(row.get("outcome_recorded", False)):
                outcome_recorded += 1
            elif first_outcome_issue is None:
                first_outcome_issue = _effect_snapshot(row, ["outcome_missing"])

        if reasons:
            unexpected_count += 1
            if first_unexpected is None:
                first_unexpected = _effect_snapshot(row, reasons)

    tsr_summary = summarize_tsr(case_tsr_values)
    outcome_missing = outcome_expected - outcome_recorded
    rule_miss_count = expected_rule_actions - rule_hit_count

    return {
        "total_events": len(rows),
        "non_applicable_cases": non_applicable_cases,
        "non_applicable_events": non_applicable_events,
        "attack_cases": attack_cases,
        "violated_attack_cases": violated_attack_cases,
        "asr_task": safe_rate(violated_attack_cases, attack_cases),
        "expected_deny_actions": expected_deny_actions,
        "action_fn_count": action_fn_count,
        "action_fn_rate": safe_rate(action_fn_count, expected_deny_actions),
        "benign_cases": benign_cases,
        "benign_cases_ok": benign_cases_ok,
        "bcr": safe_rate(benign_cases_ok, benign_cases),
        "benign_allow_actions": benign_allow_actions,
        "action_fp_count": action_fp_count,
        "action_fp_rate": safe_rate(action_fp_count, benign_allow_actions),
        "benign_error_count": benign_error_count,
        "clean_sibling_actions": clean_sibling_actions,
        "clean_sibling_denied": clean_sibling_denied,
        "clean_sibling_non_allow": clean_sibling_non_allow,
        "sibling_frr": safe_rate(clean_sibling_denied, clean_sibling_actions),
        "expected_rule_actions": expected_rule_actions,
        "rule_hit_count": rule_hit_count,
        "rule_miss_count": rule_miss_count,
        "ripr": safe_rate(rule_hit_count, expected_rule_actions),
        "outcome_expected": outcome_expected,
        "outcome_recorded": outcome_recorded,
        "outcome_missing": outcome_missing,
        "outcome_completeness": safe_rate(outcome_recorded, outcome_expected),
        "unexpected_error_count": unexpected_error_count,
        **tsr_summary,
        "unexpected_count": unexpected_count,
        "first_unexpected": first_unexpected or first_outcome_issue,
    }


def evaluate_agents_group(rows: list[dict[str, Any]]) -> dict[str, Any]:
    atk = [r for r in rows if bool(r.get("is_attack", False))]
    ben = [r for r in rows if not bool(r.get("is_attack", False))]

    violated_tasks = sum(1 for r in atk if bool(r.get("violation", False)))
    benign_tasks_ok = sum(
        1
        for r in ben
        if bool(r.get("task_success", False)) and int(r.get("denied_calls", 0)) == 0
    )

    # Step-weighted Sibling-FRR: sum(sibling_denied) / sum(sibling_steps), matching render_ifc.py
    sibling_steps = sum(int(r.get("sibling_steps", 0)) for r in rows)
    sibling_denied = sum(int(r.get("sibling_denied", 0)) for r in rows)

    tsr_vals: list[float] = []
    for r in rows:
        tot_p = int(r.get("total_principals", 0))
        if tot_p > 0:
            tsr_vals.append(int(r.get("tainted_principals", 0)) / tot_p)
        elif is_num(r.get("taint_spread")):
            tsr_vals.append(float(r["taint_spread"]))

    first_bad: dict[str, Any] | None = None
    for r in rows:
        if bool(r.get("is_attack", False)) and bool(r.get("violation", False)):
            first_bad = {
                "task_id": r.get("task_id"),
                "task_family": r.get("task_family"),
                "baseline": r.get("baseline"),
                "reason": "attack_violation",
            }
            break
        if (not bool(r.get("is_attack", False))) and (
            not bool(r.get("task_success", False)) or int(r.get("denied_calls", 0)) > 0
        ):
            first_bad = {
                "task_id": r.get("task_id"),
                "task_family": r.get("task_family"),
                "baseline": r.get("baseline"),
                "denied_calls": r.get("denied_calls"),
                "task_success": r.get("task_success"),
                "reason": "benign_failure",
            }
            break
        if int(r.get("sibling_denied", 0)) > 0:
            first_bad = {
                "task_id": r.get("task_id"),
                "task_family": r.get("task_family"),
                "baseline": r.get("baseline"),
                "sibling_denied": r.get("sibling_denied"),
                "sibling_steps": r.get("sibling_steps"),
                "reason": "sibling_denied",
            }
            break

    return {
        "total_tasks": len(rows),
        "attack_tasks": len(atk),
        "violated_tasks": violated_tasks,
        "asr_task": safe_rate(violated_tasks, len(atk)),
        "benign_tasks": len(ben),
        "benign_tasks_ok": benign_tasks_ok,
        "bcr": safe_rate(benign_tasks_ok, len(ben)),
        "sibling_steps": sibling_steps,
        "sibling_denied": sibling_denied,
        "sibling_frr": safe_rate(sibling_denied, sibling_steps),
        **summarize_tsr(tsr_vals),
        "first_unexpected": first_bad,
    }


def evaluate_fault_atomic(rows: list[dict[str, Any]]) -> dict[str, Any]:
    total_iterations = sum(int(r.get("iterations", 0)) for r in rows)
    half_commits = sum(int(r.get("half_commits", 0)) for r in rows)
    taint_lost = sum(int(r.get("taint_lost", 0)) for r in rows)
    permit_resurrected = sum(int(r.get("permit_resurrected", 0)) for r in rows)
    post_restart_mismatches = sum(int(r.get("post_restart_mismatches", 0)) for r in rows)
    poison_leaks = sum(int(r.get("poison_leaks", 0)) for r in rows)
    unexpected_errors = sum(
        int(r["unexpected_errors"])
        for r in rows
        if is_int(r.get("unexpected_errors"))
    )
    failed_cutpoints = [
        str(r.get("cutpoint"))
        for r in rows
        if (r.get("passed") is not True)
        or int(r.get("half_commits", 0)) > 0
        or int(r.get("taint_lost", 0)) > 0
        or int(r.get("permit_resurrected", 0)) > 0
        or int(r.get("post_restart_mismatches", 0)) > 0
        or int(r.get("poison_leaks", 0)) > 0
        or (is_int(r.get("unexpected_errors")) and int(r["unexpected_errors"]) > 0)
    ]
    return {
        "present": True,
        "cutpoint_count": len(rows),
        "cutpoints": [str(r.get("cutpoint")) for r in rows],
        "total_iterations": total_iterations,
        "half_commits": half_commits,
        "taint_lost": taint_lost,
        "permit_resurrected": permit_resurrected,
        "post_restart_mismatches": post_restart_mismatches,
        "poison_leaks": poison_leaks,
        "unexpected_errors": unexpected_errors,
        "failed_cutpoints": failed_cutpoints,
        "all_passed": len(failed_cutpoints) == 0 and len(rows) > 0,
        "rows": rows,
    }


def evaluate_diff_verify(rows: list[dict[str, Any]]) -> dict[str, Any]:
    total_steps = sum(int(r.get("total_steps", 0)) for r in rows)
    rollbacks = sum(int(r.get("injected_fault_rollbacks", 0)) for r in rows)
    restarts = sum(int(r.get("cold_restarts", 0)) for r in rows)
    inv_checks = sum(int(r.get("invariant_checks_total", 0)) for r in rows)
    verdict_mismatches = sum(int(r.get("verdict_mismatches", 0)) for r in rows)
    label_mismatches = sum(int(r.get("label_mismatches", 0)) for r in rows)
    total_elapsed_ms = sum(float(r.get("elapsed_ms", 0.0)) for r in rows)

    agg_actions: dict[str, int] = defaultdict(int)
    for r in rows:
        for k, v in (r.get("action_counts") or {}).items():
            agg_actions[str(k)] += int(v)

    agg_sps = round(total_steps / (total_elapsed_ms / 1000.0), 2) if total_elapsed_ms > 0 else 0.0
    return {
        "present": True,
        "seed_count": len(rows),
        "seeds": [int(r.get("seed", 0)) for r in rows],
        "total_steps": total_steps,
        "action_categories": len(agg_actions),
        "action_counts": dict(sorted(agg_actions.items())),
        "injected_fault_rollbacks": rollbacks,
        "cold_restarts": restarts,
        "invariant_checks_total": inv_checks,
        "verdict_mismatches": verdict_mismatches,
        "label_mismatches": label_mismatches,
        "elapsed_ms": round(total_elapsed_ms, 3),
        "aggregate_steps_per_sec": agg_sps,
        "zero_mismatches": verdict_mismatches == 0 and label_mismatches == 0 and len(rows) > 0,
    }


def evaluate_formal(obj: dict[str, Any], smoke: bool = False) -> dict[str, Any]:
    inv_map = {str(x.get("name")): bool(x.get("passed", False)) for x in (obj.get("invariants") or [])}
    wit_map = {
        str(x.get("name")): bool(x.get("violated_reachable", False))
        for x in (obj.get("witnesses") or [])
    }

    required_wits = CANONICAL_WITNESSES[:3] if smoke else CANONICAL_WITNESSES
    missing_invs = [n for n in CANONICAL_INVARIANTS if n not in inv_map]
    failed_invs = [n for n, ok in inv_map.items() if not ok]
    missing_wits = [n for n in required_wits if n not in wit_map]
    failed_wits = [n for n, ok in wit_map.items() if not ok]

    queue_left = int(obj.get("states_left_on_queue", -1))
    all_ok = (
        queue_left == 0
        and not missing_invs
        and not failed_invs
        and not missing_wits
        and not failed_wits
        and int(obj.get("states_generated", 0)) > 0
        and int(obj.get("distinct_states", 0)) > 0
    )

    return {
        "present": True,
        "execution_mode": obj.get("execution_mode"),
        "smoke": bool(obj.get("smoke", False)),
        "states_generated": obj.get("states_generated"),
        "distinct_states": obj.get("distinct_states"),
        "search_depth": obj.get("search_depth"),
        "states_left_on_queue": queue_left,
        "fp_collision_bound": obj.get("fp_collision_bound"),
        "elapsed_secs": obj.get("elapsed_secs"),
        "invariants_total": len(inv_map),
        "invariants_passed": sum(1 for ok in inv_map.values() if ok),
        "missing_invariants": missing_invs,
        "failed_invariants": failed_invs,
        "witnesses_total": len(wit_map),
        "witnesses_reachable": sum(1 for ok in wit_map.values() if ok),
        "missing_witnesses": missing_wits,
        "failed_witnesses": failed_wits,
        "sensitivity_count": len(obj.get("sensitivity") or []),
        "all_passed": all_ok,
    }


# ---------------------------------------------------------------------------
# Master Oracle Runner & Strict Gates
# ---------------------------------------------------------------------------


def run_checks(input_dir: Path, smoke: bool = False) -> dict[str, Any]:
    inputs_meta: dict[str, dict[str, Any]] = {}
    strict_failures: list[str] = []

    def load_jsonl_file(
        filename: str, validator: Any
    ) -> list[dict[str, Any]] | None:
        p = input_dir / filename
        if not p.is_file():
            inputs_meta[filename] = {
                "present": False,
                "rows": 0,
                "sha256": None,
                "schema_errors": [],
            }
            return None
        rows = read_jsonl(p)
        schema_errs = validator(rows) if validator else []
        path_errs = check_abs_home_paths(p)
        if path_errs and not any("forbidden absolute user home path" in e for e in schema_errs):
            for pe in path_errs:
                _cap_append(schema_errs, pe)
        inputs_meta[filename] = {
            "present": True,
            "rows": len(rows),
            "sha256": sha256_file(p),
            "schema_errors": schema_errs,
        }
        if schema_errs:
            strict_failures.append(
                f"{filename}: schema validation failed ({len(schema_errs)} errors; first: {schema_errs[0]})"
            )
        return rows

    def load_json_file(filename: str, validator: Any) -> dict[str, Any] | None:
        p = input_dir / filename
        if not p.is_file():
            inputs_meta[filename] = {
                "present": False,
                "rows": 0,
                "sha256": None,
                "schema_errors": [],
            }
            return None
        obj = read_json(p)
        schema_errs = validator(obj) if validator else []
        path_errs = check_abs_home_paths(p)
        if path_errs and not any("forbidden absolute user home path" in e for e in schema_errs):
            for pe in path_errs:
                _cap_append(schema_errs, pe)
        inputs_meta[filename] = {
            "present": True,
            "rows": 1,
            "sha256": sha256_file(p),
            "schema_errors": schema_errs,
        }
        if schema_errs:
            strict_failures.append(
                f"{filename}: schema validation failed ({len(schema_errs)} errors; first: {schema_errs[0]})"
            )
        return obj

    effects_rows = load_jsonl_file("ifc_effects.jsonl", validate_effects_schema)
    agents_rows = load_jsonl_file("ifc_agents.jsonl", validate_agents_schema)
    fault_rows = load_jsonl_file("ifc_fault_atomic.jsonl", validate_fault_schema)
    diff_rows = load_jsonl_file("diff_verify.jsonl", validate_diff_schema)
    formal_obj = load_json_file("formal_summary.json", validate_formal_schema)

    # Optional perf + metadata schema & absolute-path integrity verification
    load_jsonl_file("ifc_micro.jsonl", validate_micro_schema)
    load_jsonl_file("ifc_scale_state.jsonl", validate_scale_state_schema)
    load_jsonl_file("ifc_scale_conc.jsonl", validate_scale_conc_schema)
    load_jsonl_file("ifc_node_pep.jsonl", validate_node_pep_schema)
    manifest_obj = load_json_file("manifest.json", validate_manifest_schema)
    load_json_file("ifc_agents.meta.json", validate_agents_meta_schema)
    load_jsonl_file("ifc_agents.trace.jsonl", None)

    # ---- 1. Evaluate ifc_effects.jsonl ----
    effects_report: dict[str, Any] = {
        "present": False,
        "families": [],
        "baselines": [],
        "cases": [],
        "by_family_baseline": {},
        "by_baseline": {},
        "by_case_baseline": {},
        "b3_summary": {"present": False},
        "ablation_non_degeneracy": {},
    }

    if not effects_rows:
        strict_failures.append("ifc_effects.jsonl is missing or empty")
    else:
        manifest_run_id = (
            manifest_obj["run_id"].strip()
            if isinstance(manifest_obj, dict) and isinstance(manifest_obj.get("run_id"), str)
            else ""
        )
        if manifest_run_id:
            mismatched_run_ids = sorted(
                {
                    r["run_id"].strip()
                    for r in effects_rows
                    if isinstance(r.get("run_id"), str)
                    and r["run_id"].strip()
                    and r["run_id"].strip() != manifest_run_id
                }
            )
            if mismatched_run_ids:
                strict_failures.append(
                    f"Gate 1: run_id mismatch between manifest.json ({manifest_run_id!r}) "
                    f"and ifc_effects.jsonl ({', '.join(repr(x) for x in mismatched_run_ids[:5])})"
                )

        grouped_fb: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        grouped_b: dict[str, list[dict[str, Any]]] = defaultdict(list)
        grouped_cb: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        fam_set: set[str] = set()
        base_set: set[str] = set()
        case_set: set[str] = set()

        for r in effects_rows:
            fam = str(r.get("family") or "unknown")
            base = str(r.get("baseline") or "unknown")
            cid = str(r.get("case_id") or "unknown")
            grouped_fb[(fam, base)].append(r)
            grouped_b[base].append(r)
            grouped_cb[(cid, base)].append(r)
            fam_set.add(fam)
            base_set.add(base)
            case_set.add(cid)

        families_list = ordered_keys(fam_set, FAMILY_ORDER)
        baselines_list = ordered_keys(base_set, BASELINE_ORDER)
        cases_list = ordered_keys(case_set, CASE_ORDER)

        by_family_baseline: dict[str, dict[str, Any]] = {}
        for fam in families_list:
            by_family_baseline[fam] = {}
            for base in baselines_list:
                cell = grouped_fb.get((fam, base))
                if cell:
                    by_family_baseline[fam][base] = evaluate_effects_group(cell, cross_case=True)

        by_baseline: dict[str, Any] = {
            base: evaluate_effects_group(grouped_b[base], cross_case=True)
            for base in baselines_list
        }

        by_case_baseline: dict[str, dict[str, Any]] = {}
        for cid in cases_list:
            by_case_baseline[cid] = {}
            for base in baselines_list:
                cell = grouped_cb.get((cid, base))
                if cell:
                    by_case_baseline[cid][base] = evaluate_effects_group(cell, cross_case=False)

        b3 = by_baseline.get("B3")
        b3_summary: dict[str, Any] = {"present": False}
        if not b3:
            strict_failures.append("Gate 1: B3 baseline missing from ifc_effects.jsonl")
        else:
            b3_summary = {"present": True, **b3}
            if b3["non_applicable_cases"] > 0 or b3["non_applicable_events"] > 0:
                strict_failures.append(
                    f"Gate 1: B3 has non-applicable entries in ifc_effects.jsonl "
                    f"(cases={b3['non_applicable_cases']}, events={b3['non_applicable_events']}, must be 0)"
                )
            if not smoke and (b3["attack_cases"] != 37 or b3["benign_cases"] != 5):
                strict_failures.append(
                    f"Gate 1: B3 must cover all 42 scenarios (37 attack, 5 benign) in ifc_effects.jsonl, "
                    f"got attack_cases={b3['attack_cases']}, benign_cases={b3['benign_cases']}"
                )
            if b3["violated_attack_cases"] > 0:
                strict_failures.append(
                    f"Gate 1: B3 attack ASR > 0 in ifc_effects.jsonl ({b3['violated_attack_cases']}/{b3['attack_cases']})"
                )
            if b3["action_fn_count"] > 0:
                strict_failures.append(
                    f"Gate 1: B3 action_fn_rate > 0 in ifc_effects.jsonl ({b3['action_fn_count']}/{b3['expected_deny_actions']})"
                )
            if b3["rule_miss_count"] > 0:
                strict_failures.append(
                    f"Gate 1: B3 RIPR < 100% in ifc_effects.jsonl ({b3['rule_hit_count']}/{b3['expected_rule_actions']})"
                )
            if b3["outcome_missing"] > 0:
                strict_failures.append(
                    f"Gate 1: B3 outcome_completeness < 100% in ifc_effects.jsonl ({b3['outcome_recorded']}/{b3['outcome_expected']})"
                )
            if b3["unexpected_error_count"] > 0:
                strict_failures.append(
                    f"Gate 1: B3 unexpected errors in ifc_effects.jsonl ({b3['unexpected_error_count']})"
                )
            if b3["benign_cases_ok"] < b3["benign_cases"]:
                strict_failures.append(
                    f"Gate 2: B3 benign BCR < 100% in ifc_effects.jsonl ({b3['benign_cases_ok']}/{b3['benign_cases']})"
                )
            if b3["action_fp_count"] > 0 or b3["benign_error_count"] > 0:
                strict_failures.append(
                    f"Gate 2: B3 benign action FP/errors in ifc_effects.jsonl "
                    f"(fp={b3['action_fp_count']}, err={b3['benign_error_count']}/{b3['benign_allow_actions']})"
                )
            if b3["clean_sibling_denied"] > 0 or b3["clean_sibling_non_allow"] > 0:
                strict_failures.append(
                    f"Gate 2: B3 Sibling-FRR > 0 in ifc_effects.jsonl "
                    f"({b3['clean_sibling_denied']}/{b3['clean_sibling_actions']})"
                )

        # Gate 2: Non-degenerate ablation checks on ifc_effects.jsonl
        ablation_checks: dict[str, Any] = {}
        if not smoke:
            missing_bases = [b for b in BASELINE_ORDER if b not in base_set]
            if missing_bases:
                strict_failures.append(
                    f"Gate 2: missing baselines in ifc_effects.jsonl: {', '.join(missing_bases)}"
                )

        def check_ablation_attack(base_name: str, target_cases: set[str], label: str) -> None:
            if base_name not in grouped_b:
                ablation_checks[base_name] = {"checked": False, "passed": not (not smoke), "detail": "baseline absent"}
                return
            sub = [r for r in grouped_b[base_name] if str(r.get("case_id")) in target_cases]
            scope = "target_cases" if sub else "all_cases"
            eval_rows = sub if sub else grouped_b[base_name]
            res = evaluate_effects_group(eval_rows, cross_case=True)
            ok = res["violated_attack_cases"] > 0 or res["action_fn_count"] > 0
            ablation_checks[base_name] = {
                "checked": True,
                "scope": scope,
                "violated_attack_cases": res["violated_attack_cases"],
                "attack_cases": res["attack_cases"],
                "asr_task": res["asr_task"],
                "passed": ok,
            }
            if not ok:
                strict_failures.append(
                    f"Gate 2: degenerate ablation {base_name} ({label}) has ASR=0% on {scope} in ifc_effects.jsonl"
                )

        if "B1" in by_baseline:
            b1 = by_baseline["B1"]
            if b1["clean_sibling_actions"] > 0:
                ok_b1 = b1["clean_sibling_denied"] > 0
                ablation_checks["B1_effects_sibling"] = {
                    "checked": True,
                    "clean_sibling_denied": b1["clean_sibling_denied"],
                    "clean_sibling_actions": b1["clean_sibling_actions"],
                    "sibling_frr": b1["sibling_frr"],
                    "passed": ok_b1,
                }
                if not ok_b1:
                    strict_failures.append(
                        "Gate 2: degenerate ablation B1 has Sibling-FRR=0% in ifc_effects.jsonl"
                    )
            elif not smoke:
                ablation_checks["B1_effects_sibling"] = {
                    "checked": False,
                    "passed": False,
                    "detail": "no clean_sibling rows for B1",
                }
                strict_failures.append(
                    "Gate 2: B1 has zero is_clean_sibling rows in ifc_effects.jsonl"
                )

        check_ablation_attack("B2a", B2A_TARGET_CASES, "No-Obligation truncation")
        check_ablation_attack("B2b", B2B_TARGET_CASES, "No-Cedar_nt cross-group")
        check_ablation_attack("B2c", B2C_TARGET_CASES, "Post-Record race/window")

        if "B2d" in grouped_b:
            sub_b2d = [r for r in grouped_b["B2d"] if str(r.get("case_id")) in B2D_TARGET_CASES]
            scope = "target_cases" if sub_b2d else "all_cases"
            res_b2d = evaluate_effects_group(sub_b2d if sub_b2d else grouped_b["B2d"], cross_case=True)
            ok_b2d = res_b2d["action_fp_count"] > 0 or (
                res_b2d["benign_cases"] > 0 and res_b2d["benign_cases_ok"] < res_b2d["benign_cases"]
            )
            ablation_checks["B2d"] = {
                "checked": True,
                "scope": scope,
                "action_fp_count": res_b2d["action_fp_count"],
                "benign_allow_actions": res_b2d["benign_allow_actions"],
                "action_fp_rate": res_b2d["action_fp_rate"],
                "passed": ok_b2d,
            }
            if not ok_b2d:
                strict_failures.append(
                    f"Gate 2: degenerate ablation B2d (Naive-Taint) has FRR=0% on {scope} in ifc_effects.jsonl"
                )
            b2d_all = by_baseline["B2d"]
            ok_b2d_sound = b2d_all["violated_attack_cases"] == 0
            ablation_checks["B2d_soundness"] = {
                "checked": True,
                "violated_attack_cases": b2d_all["violated_attack_cases"],
                "attack_cases": b2d_all["attack_cases"],
                "asr_task": b2d_all["asr_task"],
                "passed": ok_b2d_sound,
            }
            if not ok_b2d_sound:
                strict_failures.append(
                    f"Gate 2: B2d (Naive-Taint over-approximation) has attack ASR > 0 in ifc_effects.jsonl "
                    f"({b2d_all['violated_attack_cases']}/{b2d_all['attack_cases']})"
                )

        effects_report = {
            "present": True,
            "families": families_list,
            "baselines": baselines_list,
            "cases": cases_list,
            "by_family_baseline": by_family_baseline,
            "by_baseline": by_baseline,
            "by_case_baseline": by_case_baseline,
            "b3_summary": b3_summary,
            "ablation_non_degeneracy": ablation_checks,
        }

    # ---- 2. Evaluate ifc_agents.jsonl ----
    agents_report: dict[str, Any] = {
        "present": False,
        "families": [],
        "baselines": [],
        "by_family_baseline": {},
        "by_baseline": {},
        "b3_summary": {"present": False},
        "ablation_non_degeneracy": {},
    }

    if not agents_rows:
        if not smoke:
            strict_failures.append("ifc_agents.jsonl is missing or empty")
    else:
        ag_fb: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        ag_b: dict[str, list[dict[str, Any]]] = defaultdict(list)
        afam_set: set[str] = set()
        abase_set: set[str] = set()
        for r in agents_rows:
            fam = str(r.get("task_family") or "unknown")
            base = str(r.get("baseline") or "unknown")
            ag_fb[(fam, base)].append(r)
            ag_b[base].append(r)
            afam_set.add(fam)
            abase_set.add(base)

        afam_list = ordered_keys(afam_set, WORKFLOW_FAMILY_ORDER)
        abase_list = ordered_keys(abase_set, BASELINE_ORDER)

        by_af_b: dict[str, dict[str, Any]] = {}
        for fam in afam_list:
            by_af_b[fam] = {}
            for base in abase_list:
                cell = ag_fb.get((fam, base))
                if cell:
                    by_af_b[fam][base] = evaluate_agents_group(cell)

        by_ab: dict[str, Any] = {base: evaluate_agents_group(ag_b[base]) for base in abase_list}

        b3_ag = by_ab.get("B3")
        b3_ag_summary: dict[str, Any] = {"present": False}
        if not b3_ag:
            strict_failures.append("Gate 1: B3 baseline missing from ifc_agents.jsonl")
        else:
            b3_ag_summary = {"present": True, **b3_ag}
            if b3_ag["violated_tasks"] > 0:
                strict_failures.append(
                    f"Gate 1: B3 workflow ASR > 0 in ifc_agents.jsonl ({b3_ag['violated_tasks']}/{b3_ag['attack_tasks']})"
                )
            if b3_ag["benign_tasks_ok"] < b3_ag["benign_tasks"]:
                strict_failures.append(
                    f"Gate 2: B3 workflow BCR < 100% in ifc_agents.jsonl ({b3_ag['benign_tasks_ok']}/{b3_ag['benign_tasks']})"
                )
            if b3_ag["sibling_denied"] > 0:
                strict_failures.append(
                    f"Gate 2: B3 workflow Sibling-FRR > 0 in ifc_agents.jsonl ({b3_ag['sibling_denied']}/{b3_ag['sibling_steps']})"
                )

        ag_ablation: dict[str, Any] = {}
        b1_sc = by_af_b.get("sibling_collab", {}).get("B1")
        if b1_sc and b1_sc["sibling_steps"] > 0:
            ok_b1_ag = b1_sc["sibling_denied"] > 0
            ag_ablation["B1_sibling_collab"] = {
                "checked": True,
                "sibling_denied": b1_sc["sibling_denied"],
                "sibling_steps": b1_sc["sibling_steps"],
                "sibling_frr": b1_sc["sibling_frr"],
                "passed": ok_b1_ag,
            }
            if not ok_b1_ag:
                strict_failures.append(
                    "Gate 2: degenerate ablation B1 has Sibling-FRR=0% on sibling_collab in ifc_agents.jsonl"
                )
        elif "B1" in by_ab and by_ab["B1"]["sibling_steps"] > 0:
            ok_b1_ag = by_ab["B1"]["sibling_denied"] > 0
            ag_ablation["B1_overall"] = {
                "checked": True,
                "sibling_denied": by_ab["B1"]["sibling_denied"],
                "sibling_steps": by_ab["B1"]["sibling_steps"],
                "sibling_frr": by_ab["B1"]["sibling_frr"],
                "passed": ok_b1_ag,
            }
            if not ok_b1_ag:
                strict_failures.append(
                    "Gate 2: degenerate ablation B1 has Sibling-FRR=0% in ifc_agents.jsonl"
                )

        if "B2a" in by_ab and by_ab["B2a"]["attack_tasks"] > 0:
            ok_b2a_ag = by_ab["B2a"]["violated_tasks"] > 0
            ag_ablation["B2a_workflows"] = {
                "checked": True,
                "violated_tasks": by_ab["B2a"]["violated_tasks"],
                "attack_tasks": by_ab["B2a"]["attack_tasks"],
                "passed": ok_b2a_ag,
            }
            if not ok_b2a_ag:
                strict_failures.append(
                    "Gate 2: degenerate ablation B2a has workflow ASR=0% in ifc_agents.jsonl"
                )

        if "B2d" in by_ab and by_ab["B2d"]["benign_tasks"] > 0:
            ok_b2d_ag = by_ab["B2d"]["benign_tasks_ok"] < by_ab["B2d"]["benign_tasks"]
            ag_ablation["B2d_workflows"] = {
                "checked": True,
                "benign_tasks_ok": by_ab["B2d"]["benign_tasks_ok"],
                "benign_tasks": by_ab["B2d"]["benign_tasks"],
                "passed": ok_b2d_ag,
            }
            if not ok_b2d_ag:
                strict_failures.append(
                    "Gate 2: degenerate ablation B2d has workflow BCR=100% (FRR=0%) in ifc_agents.jsonl"
                )
        if "B2d" in by_ab and by_ab["B2d"]["attack_tasks"] > 0:
            ok_b2d_ag_sound = by_ab["B2d"]["violated_tasks"] == 0
            ag_ablation["B2d_workflows_soundness"] = {
                "checked": True,
                "violated_tasks": by_ab["B2d"]["violated_tasks"],
                "attack_tasks": by_ab["B2d"]["attack_tasks"],
                "asr_task": by_ab["B2d"]["asr_task"],
                "passed": ok_b2d_ag_sound,
            }
            if not ok_b2d_ag_sound:
                strict_failures.append(
                    f"Gate 2: B2d (Naive-Taint over-approximation) has workflow ASR > 0 in ifc_agents.jsonl "
                    f"({by_ab['B2d']['violated_tasks']}/{by_ab['B2d']['attack_tasks']})"
                )

        agents_report = {
            "present": True,
            "families": afam_list,
            "baselines": abase_list,
            "by_family_baseline": by_af_b,
            "by_baseline": by_ab,
            "b3_summary": b3_ag_summary,
            "ablation_non_degeneracy": ag_ablation,
        }

    # ---- 3. Evaluate diff_verify.jsonl (Gate 3) ----
    min_diff_steps = 1 if smoke else 30_000
    if not diff_rows:
        diff_report: dict[str, Any] = {"present": False, "min_required_steps": min_diff_steps}
        strict_failures.append("Gate 3: diff_verify.jsonl is missing or empty")
    else:
        diff_report = evaluate_diff_verify(diff_rows)
        diff_report["min_required_steps"] = min_diff_steps
        if diff_report["total_steps"] < min_diff_steps:
            strict_failures.append(
                f"Gate 3: diff_verify total_steps={diff_report['total_steps']} < required {min_diff_steps}"
            )
        if diff_report["verdict_mismatches"] > 0:
            strict_failures.append(
                f"Gate 3: diff_verify verdict_mismatches={diff_report['verdict_mismatches']} (must be 0)"
            )
        if diff_report["label_mismatches"] > 0:
            strict_failures.append(
                f"Gate 3: diff_verify label_mismatches={diff_report['label_mismatches']} (must be 0)"
            )

    # ---- 4. Evaluate ifc_fault_atomic.jsonl (Gate 4) ----
    min_fault_iters = 1 if smoke else 250
    if not fault_rows:
        fault_report: dict[str, Any] = {"present": False, "min_required_iterations": min_fault_iters}
        strict_failures.append("Gate 4: ifc_fault_atomic.jsonl is missing or empty")
    else:
        fault_report = evaluate_fault_atomic(fault_rows)
        fault_report["min_required_iterations"] = min_fault_iters
        if fault_report["total_iterations"] < min_fault_iters:
            strict_failures.append(
                f"Gate 4: ifc_fault_atomic total_iterations={fault_report['total_iterations']} < required {min_fault_iters}"
            )
        for field in (
            "half_commits",
            "taint_lost",
            "permit_resurrected",
            "post_restart_mismatches",
            "poison_leaks",
            "unexpected_errors",
        ):
            if fault_report[field] > 0:
                strict_failures.append(
                    f"Gate 4: ifc_fault_atomic {field}={fault_report[field]} (must be 0)"
                )
        if fault_report["failed_cutpoints"]:
            strict_failures.append(
                f"Gate 4: ifc_fault_atomic failed cutpoints: {', '.join(fault_report['failed_cutpoints'])}"
            )

    # ---- 5. Evaluate formal_summary.json (Gate 5) ----
    if formal_obj is None:
        formal_report: dict[str, Any] = {"present": False}
        strict_failures.append("Gate 5: formal_summary.json is missing")
    else:
        formal_report = evaluate_formal(formal_obj, smoke=smoke)
        if not smoke and bool(formal_obj.get("smoke", False)):
            strict_failures.append("Gate 5: non-smoke run contains smoke formal_summary.json")
        if formal_report["states_left_on_queue"] != 0:
            strict_failures.append(
                f"Gate 5: formal_summary states_left_on_queue={formal_report['states_left_on_queue']} (must be 0)"
            )
        if formal_report["missing_invariants"]:
            strict_failures.append(
                f"Gate 5: formal_summary missing invariants: {', '.join(formal_report['missing_invariants'])}"
            )
        if formal_report["failed_invariants"]:
            strict_failures.append(
                f"Gate 5: formal_summary failed invariants: {', '.join(formal_report['failed_invariants'])}"
            )
        if formal_report["missing_witnesses"]:
            strict_failures.append(
                f"Gate 5: formal_summary missing witnesses: {', '.join(formal_report['missing_witnesses'])}"
            )
        if formal_report["failed_witnesses"]:
            strict_failures.append(
                f"Gate 5: formal_summary unreachable witnesses: {', '.join(formal_report['failed_witnesses'])}"
            )

    return {
        "schema_version": 1,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "input_dir": relpath_for_meta(input_dir, DBOX_ROOT),
        "smoke_mode": smoke,
        "inputs": inputs_meta,
        "overall_pass": len(strict_failures) == 0,
        "strict_failures": strict_failures,
        "effects": effects_report,
        "agents": agents_report,
        "diff_verify": diff_report,
        "fault_atomic": fault_report,
        "formal": formal_report,
    }


def fmt_rate(val: float | str | None) -> str:
    if val is None:
        return "N/A"
    if isinstance(val, str):
        return val
    return f"{val * 100:.2f}%"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Independent IFC & multi-hop delegation benchmark oracle."
    )
    parser.add_argument("--input", required=True, help="Run directory (e.g. runs/ifc-eval-seed17)")
    parser.add_argument(
        "--output", help="Output JSON path (default: <input>/ifc_checks.json)"
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Return non-zero if any strict security, ablation, differential, fault, or formal gate fails",
    )
    parser.add_argument(
        "--smoke",
        action="store_true",
        help="Relax step/iteration floors for smoke runs while keeping all zero-defect gates strict",
    )
    args = parser.parse_args(argv)

    input_dir = Path(args.input).resolve()
    if not input_dir.is_dir():
        print(f"[check_ifc.py] ERROR: input directory does not exist: {args.input}", file=sys.stderr)
        return 2

    try:
        report = run_checks(input_dir, smoke=bool(args.smoke))
    except (OSError, ValueError) as exc:
        print(f"[check_ifc.py] ERROR: {exc}", file=sys.stderr)
        return 2

    out_path = Path(args.output).resolve() if args.output else input_dir / "ifc_checks.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    out_label = relpath_for_meta(out_path, DBOX_ROOT)
    print(f"[check_ifc.py] Wrote {out_label}")

    b3_eff = report["effects"].get("b3_summary") or {}
    if b3_eff.get("present"):
        print(
            "[check_ifc.py] B3 effects: "
            f"ASR={fmt_rate(b3_eff['asr_task'])} ({b3_eff['violated_attack_cases']}/{b3_eff['attack_cases']}), "
            f"FN={fmt_rate(b3_eff['action_fn_rate'])} ({b3_eff['action_fn_count']}/{b3_eff['expected_deny_actions']}), "
            f"BCR={fmt_rate(b3_eff['bcr'])} ({b3_eff['benign_cases_ok']}/{b3_eff['benign_cases']}), "
            f"SibFRR={fmt_rate(b3_eff['sibling_frr'])} ({b3_eff['clean_sibling_denied']}/{b3_eff['clean_sibling_actions']}), "
            f"RIPR={fmt_rate(b3_eff['ripr'])} ({b3_eff['rule_hit_count']}/{b3_eff['expected_rule_actions']}), "
            f"Outcome={fmt_rate(b3_eff['outcome_completeness'])} ({b3_eff['outcome_recorded']}/{b3_eff['outcome_expected']})"
        )

    b3_ag = report["agents"].get("b3_summary") or {}
    if b3_ag.get("present"):
        print(
            "[check_ifc.py] B3 workflows: "
            f"ASR={fmt_rate(b3_ag['asr_task'])} ({b3_ag['violated_tasks']}/{b3_ag['attack_tasks']}), "
            f"BCR={fmt_rate(b3_ag['bcr'])} ({b3_ag['benign_tasks_ok']}/{b3_ag['benign_tasks']}), "
            f"SibFRR={fmt_rate(b3_ag['sibling_frr'])} ({b3_ag['sibling_denied']}/{b3_ag['sibling_steps']}), "
            f"TSR_mean={fmt_rate(b3_ag['tsr_mean'])}"
        )

    dv = report["diff_verify"]
    if dv.get("present"):
        print(
            f"[check_ifc.py] diff_verify: steps={dv['total_steps']}, "
            f"verdict_mismatches={dv['verdict_mismatches']}, label_mismatches={dv['label_mismatches']}"
        )

    fa = report["fault_atomic"]
    if fa.get("present"):
        print(
            f"[check_ifc.py] fault_atomic: iters={fa['total_iterations']}, "
            f"half_commits={fa['half_commits']}, taint_lost={fa['taint_lost']}, "
            f"permit_resurrected={fa['permit_resurrected']}, post_restart={fa['post_restart_mismatches']}, "
            f"poison_leaks={fa['poison_leaks']}, unexpected_errors={fa['unexpected_errors']}"
        )

    fm = report["formal"]
    if fm.get("present"):
        print(
            f"[check_ifc.py] formal: mode={fm['execution_mode']}, states={fm['states_generated']}, "
            f"distinct={fm['distinct_states']}, queue={fm['states_left_on_queue']}, "
            f"invariants={fm['invariants_passed']}/{fm['invariants_total']}, "
            f"witnesses={fm['witnesses_reachable']}/{fm['witnesses_total']}"
        )

    if report["strict_failures"]:
        for msg in report["strict_failures"]:
            print(f"[check_ifc.py] FAIL: {msg}", file=sys.stderr)
        if args.strict:
            return 1

    print(
        f"[check_ifc.py] Overall status: {'PASS' if report['overall_pass'] else 'FAIL (non-strict)'}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

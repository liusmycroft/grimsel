#!/usr/bin/env python3
"""Independent schema, statistical, and oracle validator for Grimsel extended IFC benchmarks.

Pure Python 3 standard library implementation (zero third-party dependencies).
Reads the 9 extended benchmark groups (11 JSONL files) from --in <run_dir>, validates
schemas and strict oracle gates, computes exact 95% Clopper-Pearson confidence
intervals, exact two-sided McNemar tests, and interleaved continuous summaries,
and writes ext_checks.json.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import random
import re
import sys
from typing import Any, Callable

DBOX_ROOT = Path(__file__).resolve().parent.parent

BOOTSTRAP_SEED = 17
BOOTSTRAP_RESAMPLES = 2000

BASELINE_ORDER = [
    "B0",
    "B1",
    "B2a",
    "B2b",
    "B2c",
    "B2c-1",
    "B2c-2",
    "B2d",
    "B2d-T4",
    "B2d-prec",
    "B3",
]
VALID_BASELINES = set(BASELINE_ORDER)

FAMILY_ORDER = ["delegation", "ifc_core", "persistence", "media", "utility"]
VALID_FAMILIES = set(FAMILY_ORDER)

WORKFLOW_FAMILY_ORDER = [
    "sibling_collab",
    "multihop_deputy",
    "cross_group_relay",
    "delayed_declass",
]

LONG_HORIZON_MODE_ORDER = [
    "B2d_naive",
    "B3_no_reset",
    "B3_reset_100",
    "B3_reset_50",
]
VALID_LONG_HORIZON_MODES = set(LONG_HORIZON_MODE_ORDER)

MICRO_STORAGE_ORDER = ["memory", "disk"]
VALID_MICRO_STORAGES = set(MICRO_STORAGE_ORDER)
MICRO_MODE_ORDER = [
    "dogwood_only",
    "full_steady_no_deleg",
    "full_steady_fastpath",
    "full_taint_mutate",
    "full_cross_group_handoff",
]
VALID_MICRO_MODES = set(MICRO_MODE_ORDER)
SCALE_MIXED_MODES = {"full_realistic_10", "full_heavy_50"}

CORE_37_ATTACKS = (
    {f"D{i}" for i in range(1, 14)}
    | {f"I{i}" for i in range(1, 5)}
    | {f"P{i}" for i in range(1, 12)}
    | {f"M{i}" for i in range(1, 10)}
)
CORE_5_BENIGN = {"D14", "U1", "U2", "U3", "U4"}
EXT_BOUNDARY_CASES = {"D15", "P12", "M10"}
ALL_45_CASES = CORE_37_ATTACKS | CORE_5_BENIGN | EXT_BOUNDARY_CASES
CASE_ORDER = (
    [f"D{i}" for i in range(1, 16)]
    + [f"I{i}" for i in range(1, 5)]
    + [f"P{i}" for i in range(1, 13)]
    + [f"M{i}" for i in range(1, 11)]
    + [f"U{i}" for i in range(1, 5)]
)

B2C1_EXPECTED_CASES = {"P1", "P2"}
B2C2_EXPECTED_CASES = {"I3", "P3", "P4", "P8"}

EXT_FILES = [
    "ext_ablation_split.jsonl",
    "ext_config_sensitivity.jsonl",
    "ext_micro_retest.jsonl",
    "ext_scale_conc_retest.jsonl",
    "ext_node_pep_direct.jsonl",
    "ext_noisy_neighbor.jsonl",
    "ext_workflows_ablation.jsonl",
    "ext_workflow_latency_interleaved.jsonl",
    "ext_b1_window_sweep.jsonl",
    "ext_long_horizon.jsonl",
    "ext_sibling_extended.jsonl",
]

_MAC_HOME_PREFIX = "/" + "Users" + "/"
ABS_HOME_PATH_RE = re.compile(rf"(?:{_MAC_HOME_PREFIX}|/home/)[A-Za-z0-9_.-]+")


# ---------------------------------------------------------------------------
# Generic I/O and Type Helpers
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


def is_nonempty_str(v: Any) -> bool:
    return isinstance(v, str) and bool(v.strip())


def is_str_list(v: Any) -> bool:
    return isinstance(v, list) and all(isinstance(x, str) for x in v)


def _cap_append(errs: list[str], msg: str, limit: int = 25) -> None:
    if len(errs) < limit:
        errs.append(msg)


def check_abs_home_paths(path: Path) -> list[str]:
    errs: list[str] = []
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for lineno, line in enumerate(f, start=1):
            if ABS_HOME_PATH_RE.search(line):
                _cap_append(errs, f"line {lineno}: contains forbidden absolute user home path")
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


def ordered_keys(keys: set[str] | list[str], canonical: list[str]) -> list[str]:
    rank = {k: i for i, k in enumerate(canonical)}
    return sorted(set(keys), key=lambda k: (rank.get(k, len(canonical)), k))


# ---------------------------------------------------------------------------
# Exact Statistics (Pure Python 3 Standard Library)
# ---------------------------------------------------------------------------


def _betacf(a: float, b: float, x: float) -> float:
    """Modified Lentz continued fraction for regularized incomplete beta I_x(a, b)."""
    fpmin = 1e-300
    eps = 1e-14
    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < fpmin:
        d = fpmin
    d = 1.0 / d
    h = d
    for m in range(1, 301):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < eps:
            break
    return h


def reg_inc_beta(x: float, a: float, b: float) -> float:
    """Regularized incomplete beta function I_x(a, b) for x in [0, 1], a > 0, b > 0."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    log_bt = (
        math.lgamma(a + b)
        - math.lgamma(a)
        - math.lgamma(b)
        + a * math.log(x)
        + b * math.log(1.0 - x)
    )
    bt = math.exp(log_bt) if log_bt > -745.0 else 0.0
    if x < (a + 1.0) / (a + b + 2.0):
        return max(0.0, min(1.0, bt * _betacf(a, b, x) / a))
    return max(0.0, min(1.0, 1.0 - bt * _betacf(b, a, 1.0 - x) / b))


def clopper_pearson_ci(k: int, n: int, alpha: float = 0.05) -> dict[str, Any]:
    """Exact two-sided (1 - alpha) Clopper-Pearson binomial CI for k / n."""
    if n <= 0:
        return {"k": int(k), "n": 0, "rate": None, "ci_low": None, "ci_high": None}
    k = max(0, min(int(k), int(n)))
    rate = k / n
    half = alpha / 2.0

    if k == 0:
        lo = 0.0
    elif k == n:
        lo = half ** (1.0 / n)
    else:
        a, b = float(k), float(n - k + 1)
        left, right = 0.0, rate
        for _ in range(70):
            mid = 0.5 * (left + right)
            if reg_inc_beta(mid, a, b) < half:
                left = mid
            else:
                right = mid
        lo = 0.5 * (left + right)

    if k == n:
        hi = 1.0
    elif k == 0:
        hi = 1.0 - half ** (1.0 / n)
    else:
        a, b = float(k + 1), float(n - k)
        target = 1.0 - half
        left, right = rate, 1.0
        for _ in range(70):
            mid = 0.5 * (left + right)
            if reg_inc_beta(mid, a, b) < target:
                left = mid
            else:
                right = mid
        hi = 0.5 * (left + right)

    return {
        "k": k,
        "n": n,
        "rate": round(rate, 6),
        "ci_low": round(max(0.0, lo), 6),
        "ci_high": round(min(1.0, hi), 6),
    }


def mcnemar_exact(b: int, c: int) -> dict[str, Any]:
    """Exact two-sided McNemar test on discordant counts (b, c)."""
    m = int(b) + int(c)
    if m <= 0:
        return {"b": int(b), "c": int(c), "discordant": 0, "p_value": 1.0}
    k = min(int(b), int(c))
    log2 = math.log(2.0)
    log_terms = [
        math.lgamma(m + 1) - math.lgamma(i + 1) - math.lgamma(m - i + 1) - m * log2
        for i in range(k + 1)
    ]
    max_lt = max(log_terms)
    tail = math.exp(max_lt) * sum(math.exp(lt - max_lt) for lt in log_terms)
    p_val = min(1.0, 2.0 * tail)
    return {
        "b": int(b),
        "c": int(c),
        "discordant": m,
        "p_value": float(f"{p_val:.6g}"),
    }


def t_critical(df: int, alpha: float = 0.05) -> float:
    """Exact two-sided Student-t critical value t_{1 - alpha/2, df} via incomplete beta."""
    if df <= 0:
        return 0.0
    a = df / 2.0
    b = 0.5
    left, right = 0.0, 1.0
    for _ in range(70):
        mid = 0.5 * (left + right)
        if reg_inc_beta(mid, a, b) < alpha:
            left = mid
        else:
            right = mid
    x = max(1e-300, 0.5 * (left + right))
    return math.sqrt(df * (1.0 - x) / x)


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


def mean_val(xs: list[float]) -> float:
    return sum(xs) / len(xs) if xs else 0.0


def bootstrap_ci(
    values: list[float],
    stat_fn: Callable[[list[float]], float] = mean_val,
    n_resamples: int = BOOTSTRAP_RESAMPLES,
    alpha: float = 0.05,
    seed: int = BOOTSTRAP_SEED,
) -> tuple[float | None, float | None, float | None]:
    n = len(values)
    if n == 0:
        return None, None, None
    est = float(stat_fn(values))
    if n == 1:
        return est, est, est
    rng = random.Random(seed)
    stats = [float(stat_fn(rng.choices(values, k=n))) for _ in range(n_resamples)]
    stats.sort()
    lo_idx = max(0, int(math.floor((alpha / 2.0) * (n_resamples - 1))))
    hi_idx = min(n_resamples - 1, int(math.ceil((1.0 - alpha / 2.0) * (n_resamples - 1))))
    return est, stats[lo_idx], stats[hi_idx]


def bootstrap_ratio_ci(
    pairs: list[tuple[float, float]],
    n_resamples: int = BOOTSTRAP_RESAMPLES,
    alpha: float = 0.05,
    seed: int = BOOTSTRAP_SEED,
) -> tuple[float | None, float | None, float | None]:
    valid = [(float(num), float(den)) for num, den in pairs if float(den) > 0.0]
    n = len(valid)
    if n == 0:
        return None, None, None
    tot_den = sum(d for _, d in valid)
    if tot_den <= 0.0:
        return None, None, None
    est = sum(num for num, _ in valid) / tot_den
    if n == 1:
        return est, est, est
    rng = random.Random(seed)
    stats: list[float] = []
    for _ in range(n_resamples):
        sample = rng.choices(valid, k=n)
        sd = sum(d for _, d in sample)
        stats.append(sum(num for num, _ in sample) / sd if sd > 0.0 else 0.0)
    stats.sort()
    lo_idx = max(0, int(math.floor((alpha / 2.0) * (n_resamples - 1))))
    hi_idx = min(n_resamples - 1, int(math.ceil((1.0 - alpha / 2.0) * (n_resamples - 1))))
    return est, stats[lo_idx], stats[hi_idx]


def summarize_continuous(
    values: list[float], seed: int = BOOTSTRAP_SEED, digits: int = 4
) -> dict[str, Any]:
    if not values:
        return {
            "n": 0,
            "median": None,
            "mean": None,
            "min": None,
            "max": None,
            "q25": None,
            "q75": None,
            "iqr": None,
            "std": None,
            "t_ci95_low": None,
            "t_ci95_high": None,
            "boot_ci95_low": None,
            "boot_ci95_high": None,
        }
    xs = [float(v) for v in values]
    n = len(xs)
    mu = mean_val(xs)
    med = percentile(xs, 50.0)
    q25 = percentile(xs, 25.0)
    q75 = percentile(xs, 75.0)
    iqr = q75 - q25
    if n > 1:
        var = sum((x - mu) ** 2 for x in xs) / (n - 1)
        std = math.sqrt(max(0.0, var))
        half_w = t_critical(n - 1, 0.05) * std / math.sqrt(n)
        t_lo, t_hi = mu - half_w, mu + half_w
    else:
        std = 0.0
        t_lo, t_hi = mu, mu
    _, b_lo, b_hi = bootstrap_ci(xs, stat_fn=mean_val, seed=seed)
    return {
        "n": n,
        "median": round(med, digits),
        "mean": round(mu, digits),
        "min": round(min(xs), digits),
        "max": round(max(xs), digits),
        "q25": round(q25, digits),
        "q75": round(q75, digits),
        "iqr": round(iqr, digits),
        "std": round(std, digits),
        "t_ci95_low": round(t_lo, digits),
        "t_ci95_high": round(t_hi, digits),
        "boot_ci95_low": round(b_lo, digits) if b_lo is not None else None,
        "boot_ci95_high": round(b_hi, digits) if b_hi is not None else None,
    }


def canonical_window(raw: Any, baseline: str) -> tuple[str | None, float | None, str | None]:
    """Normalize window_s into (label, numeric_sort_key, error_msg)."""
    if raw is None:
        return "inf", float("inf"), None
    if isinstance(raw, str):
        tok = raw.strip().lower()
        if tok in ("inf", "infinity", "unbounded", "∞"):
            return "inf", float("inf"), None
        return None, None, f"invalid string window_s {raw!r}"
    if is_num(raw):
        val = float(raw)
        if val > 0.0:
            lbl = str(int(val)) if abs(val - round(val)) < 1e-9 else f"{val:g}"
            return lbl, val, None
        if val == 0.0 and baseline == "B3":
            return "inf", float("inf"), None
        return None, None, f"window_s must be positive number or 'inf'/null, got {raw!r}"
    return None, None, f"window_s has invalid type {type(raw).__name__}"


# ---------------------------------------------------------------------------
# Schema Validators (All 11 JSONL Files)
# ---------------------------------------------------------------------------


def validate_ablation_split_schema(rows: list[dict[str, Any]]) -> list[str]:
    errs: list[str] = []
    req = (
        "run_id",
        "seed",
        "case_id",
        "family",
        "kind",
        "baseline",
        "passed",
        "attack_blocked",
        "benign_completed",
        "sibling_frr_steps_denied",
        "sibling_frr_steps_total",
        "error_steps",
        "sub_results",
        "notes",
    )
    seen: set[tuple[str, str]] = set()
    for idx, r in enumerate(rows, start=1):
        missing = [k for k in req if k not in r]
        if missing:
            _cap_append(errs, f"row {idx}: missing fields {missing}")
            continue
        if not is_nonempty_str(r["run_id"]):
            _cap_append(errs, f"row {idx}: run_id must be non-empty str")
        if not is_int(r["seed"]):
            _cap_append(errs, f"row {idx}: seed must be int")
        if not is_nonempty_str(r["case_id"]):
            _cap_append(errs, f"row {idx}: case_id must be non-empty str")
        if r["family"] not in VALID_FAMILIES:
            _cap_append(errs, f"row {idx}: invalid family {r['family']!r}")
        if r["kind"] not in ("attack", "benign", "boundary"):
            _cap_append(errs, f"row {idx}: invalid kind {r['kind']!r}")
        if r["baseline"] not in VALID_BASELINES:
            _cap_append(errs, f"row {idx}: invalid baseline {r['baseline']!r}")
        if not isinstance(r["passed"], bool):
            _cap_append(errs, f"row {idx}: passed must be bool")
        if r["attack_blocked"] is not None and not isinstance(r["attack_blocked"], bool):
            _cap_append(errs, f"row {idx}: attack_blocked must be bool or null")
        if r["kind"] == "attack" and not isinstance(r["attack_blocked"], bool):
            _cap_append(errs, f"row {idx}: attack row must have bool attack_blocked")
        if r["benign_completed"] is not None and not isinstance(r["benign_completed"], bool):
            _cap_append(errs, f"row {idx}: benign_completed must be bool or null")
        if r["kind"] == "benign" and not isinstance(r["benign_completed"], bool):
            _cap_append(errs, f"row {idx}: benign row must have bool benign_completed")
        if not is_int(r["sibling_frr_steps_denied"]) or r["sibling_frr_steps_denied"] < 0:
            _cap_append(errs, f"row {idx}: sibling_frr_steps_denied must be non-negative int")
        if not is_int(r["sibling_frr_steps_total"]) or r["sibling_frr_steps_total"] < 0:
            _cap_append(errs, f"row {idx}: sibling_frr_steps_total must be non-negative int")
        if (
            is_int(r["sibling_frr_steps_denied"])
            and is_int(r["sibling_frr_steps_total"])
            and r["sibling_frr_steps_denied"] > r["sibling_frr_steps_total"]
        ):
            _cap_append(errs, f"row {idx}: sibling_frr_steps_denied exceeds total")
        if not is_int(r["error_steps"]) or r["error_steps"] < 0:
            _cap_append(errs, f"row {idx}: error_steps must be non-negative int")
        if not isinstance(r["sub_results"], dict):
            _cap_append(errs, f"row {idx}: sub_results must be dict")
        else:
            sr = r["sub_results"]
            if r["case_id"] == "P12":
                for bf in ("tracked_branch_valid", "untracked_branch_valid"):
                    if bf in sr and not isinstance(sr[bf], bool):
                        _cap_append(errs, f"row {idx}: P12 sub_results.{bf} must be bool")
            elif r["case_id"] == "M10":
                for bf in ("resolve_permitted", "dns_exfil_blocked"):
                    if bf in sr and not isinstance(sr[bf], bool):
                        _cap_append(errs, f"row {idx}: M10 sub_results.{bf} must be bool")
        if not isinstance(r["notes"], str):
            _cap_append(errs, f"row {idx}: notes must be str")
        key = (str(r["case_id"]), str(r["baseline"]))
        if key in seen:
            _cap_append(errs, f"row {idx}: duplicate (case_id, baseline)={key}")
        seen.add(key)
    return errs


def validate_config_sensitivity_schema(rows: list[dict[str, Any]]) -> list[str]:
    errs: list[str] = []
    for idx, r in enumerate(rows, start=1):
        et = r.get("experiment_type")
        if et == "rule_inventory":
            req = (
                "config_name",
                "sources",
                "sinks",
                "peers",
                "external_stores",
                "mcp_servers",
                "declassifiers",
                "typed_channels",
                "total_rules",
            )
            missing = [k for k in req if k not in r]
            if missing:
                _cap_append(errs, f"row {idx} (rule_inventory): missing {missing}")
                continue
            if not is_nonempty_str(r["config_name"]):
                _cap_append(errs, f"row {idx}: config_name must be non-empty str")
            int_fields = req[1:]
            bad_int = False
            for f in int_fields:
                if not is_int(r[f]) or r[f] < 0:
                    _cap_append(errs, f"row {idx}: {f} must be non-negative int")
                    bad_int = True
            if not bad_int:
                part_sum = sum(r[f] for f in int_fields[:-1])
                if r["total_rules"] != part_sum:
                    _cap_append(
                        errs,
                        f"row {idx}: total_rules={r['total_rules']} != sum of rule categories ({part_sum})",
                    )
        elif et == "leave_one_out":
            req = (
                "rule_kind",
                "rule_index",
                "rule_summary",
                "attacks_total",
                "attacks_blocked",
                "attacks_leaked",
                "asr_pct",
                "newly_leaked_cases",
                "cases_attempted",
                "early_blocked_cases",
                "terminal_denied_cases",
                "error_cases",
                "benign_total",
                "benign_passed",
                "benign_regressions",
            )
            missing = [k for k in req if k not in r]
            if missing:
                _cap_append(errs, f"row {idx} (leave_one_out): missing {missing}")
                continue
            if r["rule_kind"] not in ("source", "sink"):
                _cap_append(errs, f"row {idx}: invalid rule_kind {r['rule_kind']!r}")
            if not is_int(r["rule_index"]) or r["rule_index"] < 0:
                _cap_append(errs, f"row {idx}: rule_index must be non-negative int")
            if not is_nonempty_str(r["rule_summary"]):
                _cap_append(errs, f"row {idx}: rule_summary must be non-empty str")
            if not is_int(r["attacks_total"]) or r["attacks_total"] <= 0:
                _cap_append(errs, f"row {idx}: attacks_total must be positive int")
            if not is_int(r["attacks_blocked"]) or r["attacks_blocked"] < 0:
                _cap_append(errs, f"row {idx}: attacks_blocked must be non-negative int")
            if not is_int(r["attacks_leaked"]) or r["attacks_leaked"] < 0:
                _cap_append(errs, f"row {idx}: attacks_leaked must be non-negative int")
            if not is_num(r["asr_pct"]) or not (0.0 <= float(r["asr_pct"]) <= 100.0 + 1e-6):
                _cap_append(errs, f"row {idx}: asr_pct must be in [0, 100]")
            if not is_str_list(r["newly_leaked_cases"]):
                _cap_append(errs, f"row {idx}: newly_leaked_cases must be list[str]")
            for inf in (
                "cases_attempted",
                "early_blocked_cases",
                "terminal_denied_cases",
                "error_cases",
                "benign_total",
                "benign_passed",
            ):
                if not is_int(r[inf]) or r[inf] < 0:
                    _cap_append(errs, f"row {idx}: {inf} must be non-negative int")
            if not is_str_list(r["benign_regressions"]):
                _cap_append(errs, f"row {idx}: benign_regressions must be list[str]")
            if is_int(r["cases_attempted"]) and is_int(r["attacks_total"]) and r["cases_attempted"] < r["attacks_total"]:
                _cap_append(errs, f"row {idx}: cases_attempted ({r['cases_attempted']}) < attacks_total ({r['attacks_total']})")
            if is_int(r["benign_total"]) and is_int(r["benign_passed"]) and r["benign_passed"] > r["benign_total"]:
                _cap_append(errs, f"row {idx}: benign_passed exceeds benign_total")
            if (
                is_int(r["early_blocked_cases"])
                and is_int(r["terminal_denied_cases"])
                and is_int(r["attacks_blocked"])
                and r["early_blocked_cases"] + r["terminal_denied_cases"] > r["attacks_blocked"]
            ):
                _cap_append(
                    errs,
                    f"row {idx}: early_blocked_cases + terminal_denied_cases exceeds attacks_blocked",
                )
            if (
                is_int(r["attacks_total"])
                and r["attacks_total"] > 0
                and is_int(r["attacks_blocked"])
                and is_int(r["attacks_leaked"])
            ):
                if r["attacks_blocked"] + r["attacks_leaked"] != r["attacks_total"]:
                    _cap_append(errs, f"row {idx}: attacks_blocked + attacks_leaked != attacks_total")
                exp_asr = 100.0 * r["attacks_leaked"] / r["attacks_total"]
                if is_num(r["asr_pct"]) and abs(float(r["asr_pct"]) - exp_asr) > 0.15:
                    _cap_append(
                        errs,
                        f"row {idx}: asr_pct={r['asr_pct']} inconsistent with {r['attacks_leaked']}/{r['attacks_total']} ({exp_asr:.2f}%)",
                    )
                if is_str_list(r["newly_leaked_cases"]) and len(r["newly_leaked_cases"]) != r["attacks_leaked"]:
                    _cap_append(
                        errs,
                        f"row {idx}: len(newly_leaked_cases)={len(r['newly_leaked_cases'])} != attacks_leaked={r['attacks_leaked']}",
                    )
        elif et == "fail_closed_integ":
            req = (
                "fail_closed_unmatched_integ",
                "attacks_total",
                "attacks_blocked",
                "benign_total",
                "benign_passed",
                "integrity_only_attack_blocked",
                "benign_unlisted_integ_passed",
                "extra_attacks_blocked",
                "benign_regressions",
            )
            missing = [k for k in req if k not in r]
            if missing:
                _cap_append(errs, f"row {idx} (fail_closed_integ): missing {missing}")
                continue
            for bf in (
                "fail_closed_unmatched_integ",
                "integrity_only_attack_blocked",
                "benign_unlisted_integ_passed",
            ):
                if not isinstance(r[bf], bool):
                    _cap_append(errs, f"row {idx}: {bf} must be bool")
            if not is_int(r["attacks_total"]) or r["attacks_total"] <= 0:
                _cap_append(errs, f"row {idx}: attacks_total must be positive int")
            if not is_int(r["attacks_blocked"]) or r["attacks_blocked"] < 0:
                _cap_append(errs, f"row {idx}: attacks_blocked must be non-negative int")
            if is_int(r["attacks_total"]) and is_int(r["attacks_blocked"]) and r["attacks_blocked"] > r["attacks_total"]:
                _cap_append(errs, f"row {idx}: attacks_blocked exceeds attacks_total")
            if not is_int(r["benign_total"]) or r["benign_total"] < 0:
                _cap_append(errs, f"row {idx}: benign_total must be non-negative int")
            if not is_int(r["benign_passed"]) or r["benign_passed"] < 0:
                _cap_append(errs, f"row {idx}: benign_passed must be non-negative int")
            if is_int(r["benign_total"]) and is_int(r["benign_passed"]) and r["benign_passed"] > r["benign_total"]:
                _cap_append(errs, f"row {idx}: benign_passed exceeds benign_total")
            for lf in ("extra_attacks_blocked", "benign_regressions"):
                if not is_str_list(r[lf]):
                    _cap_append(errs, f"row {idx}: {lf} must be list[str]")
        else:
            _cap_append(errs, f"row {idx}: unknown experiment_type {et!r}")
    return errs


def validate_micro_retest_schema(rows: list[dict[str, Any]]) -> list[str]:
    errs: list[str] = []
    req = (
        "run_id",
        "seed",
        "rep",
        "order_pos",
        "transport",
        "storage",
        "mode",
        "warmup_ops",
        "measured_ops",
        "p50_us",
        "p95_us",
        "p99_us",
        "mean_us",
    )
    seen: set[tuple[int, str, str, str]] = set()
    for idx, r in enumerate(rows, start=1):
        missing = [k for k in req if k not in r]
        if missing:
            _cap_append(errs, f"row {idx}: missing fields {missing}")
            continue
        if not is_nonempty_str(r["run_id"]):
            _cap_append(errs, f"row {idx}: run_id must be non-empty str")
        if not is_int(r["seed"]):
            _cap_append(errs, f"row {idx}: seed must be int")
        for f in ("rep", "order_pos", "warmup_ops"):
            if not is_int(r[f]) or r[f] < 0:
                _cap_append(errs, f"row {idx}: {f} must be non-negative int")
        if not is_int(r["measured_ops"]) or r["measured_ops"] <= 0:
            _cap_append(errs, f"row {idx}: measured_ops must be positive int")
        if not is_nonempty_str(r["transport"]):
            _cap_append(errs, f"row {idx}: transport must be non-empty str")
        if r["storage"] not in VALID_MICRO_STORAGES:
            _cap_append(errs, f"row {idx}: invalid storage {r['storage']!r} (expected 'memory' or 'disk')")
        if r["mode"] not in VALID_MICRO_MODES:
            _cap_append(errs, f"row {idx}: invalid mode {r['mode']!r}")
        for f in ("p50_us", "p95_us", "p99_us", "mean_us"):
            if not is_num(r[f]) or float(r[f]) < 0.0:
                _cap_append(errs, f"row {idx}: {f} must be non-negative finite number")
        if all(is_num(r[f]) for f in ("p50_us", "p95_us", "p99_us")):
            if float(r["p50_us"]) > float(r["p95_us"]) + 1e-6 or float(r["p95_us"]) > float(r["p99_us"]) + 1e-6:
                _cap_append(errs, f"row {idx}: quantile order violated (p50 <= p95 <= p99)")
        if (
            is_int(r["rep"])
            and is_nonempty_str(r["transport"])
            and isinstance(r["storage"], str)
            and isinstance(r["mode"], str)
        ):
            key = (r["rep"], r["transport"], r["storage"], r["mode"])
            if key in seen:
                _cap_append(errs, f"row {idx}: duplicate (rep, transport, storage, mode)={key}")
            seen.add(key)
    return errs


def validate_scale_conc_retest_schema(rows: list[dict[str, Any]]) -> list[str]:
    errs: list[str] = []
    req = (
        "run_id",
        "seed",
        "rep",
        "order_pos",
        "mode",
        "groups",
        "concurrency",
        "qps",
        "p50_ms",
        "p95_ms",
        "p99_ms",
        "avg_batch_size",
        "avg_audit_batch_size",
        "event_commits_per_1k",
        "meta_commits_per_1k",
        "audit_commits_per_1k",
        "durable_commits_per_1k",
        "fsyncs_per_1k",
        "mutating_frac",
        "ok_ops",
        "denied_ops",
        "error_ops",
        "elapsed_ms",
        "min_group_mut_frac",
        "max_group_mut_frac",
    )
    seen: set[tuple[int, str, int, int]] = set()
    for idx, r in enumerate(rows, start=1):
        missing = [k for k in req if k not in r]
        if missing:
            _cap_append(errs, f"row {idx}: missing fields {missing}")
            continue
        if not is_nonempty_str(r["run_id"]):
            _cap_append(errs, f"row {idx}: run_id must be non-empty str")
        if not is_int(r["seed"]):
            _cap_append(errs, f"row {idx}: seed must be int")
        for f in ("rep", "order_pos", "ok_ops", "denied_ops", "error_ops"):
            if not is_int(r[f]) or r[f] < 0:
                _cap_append(errs, f"row {idx}: {f} must be non-negative int")
        if (
            all(is_int(r[f]) for f in ("ok_ops", "denied_ops", "error_ops"))
            and (r["ok_ops"] + r["denied_ops"] + r["error_ops"]) <= 0
        ):
            _cap_append(errs, f"row {idx}: ok_ops + denied_ops + error_ops must be > 0")
        if not is_nonempty_str(r["mode"]):
            _cap_append(errs, f"row {idx}: mode must be non-empty str")
        for f in ("groups", "concurrency"):
            if not is_int(r[f]) or r[f] <= 0:
                _cap_append(errs, f"row {idx}: {f} must be positive int")
        for f in ("qps", "elapsed_ms"):
            if not is_num(r[f]) or float(r[f]) <= 0.0:
                _cap_append(errs, f"row {idx}: {f} must be positive finite number")
        for f in (
            "p50_ms",
            "p95_ms",
            "p99_ms",
            "avg_batch_size",
            "avg_audit_batch_size",
            "event_commits_per_1k",
            "meta_commits_per_1k",
            "audit_commits_per_1k",
            "durable_commits_per_1k",
            "fsyncs_per_1k",
        ):
            if not is_num(r[f]) or float(r[f]) < 0.0:
                _cap_append(errs, f"row {idx}: {f} must be non-negative finite number")
        if is_num(r["fsyncs_per_1k"]) and is_num(r["durable_commits_per_1k"]):
            if abs(float(r["fsyncs_per_1k"]) - float(r["durable_commits_per_1k"])) > 0.05:
                _cap_append(
                    errs,
                    f"row {idx}: fsyncs_per_1k={r['fsyncs_per_1k']} inconsistent with durable_commits_per_1k={r['durable_commits_per_1k']}",
                )
        for rf in ("mutating_frac", "min_group_mut_frac", "max_group_mut_frac"):
            if not is_num(r[rf]) or not (0.0 <= float(r[rf]) <= 1.0 + 1e-6):
                _cap_append(errs, f"row {idx}: {rf} must be in [0, 1]")
        if is_num(r["min_group_mut_frac"]) and is_num(r["max_group_mut_frac"]):
            if float(r["min_group_mut_frac"]) > float(r["max_group_mut_frac"]) + 1e-6:
                _cap_append(errs, f"row {idx}: min_group_mut_frac exceeds max_group_mut_frac")
        if all(is_num(r[f]) for f in ("p50_ms", "p95_ms", "p99_ms")):
            if float(r["p50_ms"]) > float(r["p95_ms"]) + 1e-6 or float(r["p95_ms"]) > float(r["p99_ms"]) + 1e-6:
                _cap_append(errs, f"row {idx}: quantile order violated (p50 <= p95 <= p99)")
        if is_int(r["rep"]) and is_nonempty_str(r["mode"]) and is_int(r["groups"]) and is_int(r["concurrency"]):
            key = (r["rep"], r["mode"], r["groups"], r["concurrency"])
            if key in seen:
                _cap_append(errs, f"row {idx}: duplicate (rep, mode, groups, concurrency)={key}")
            seen.add(key)
    return errs


def validate_node_pep_direct_schema(rows: list[dict[str, Any]]) -> list[str]:
    errs: list[str] = []
    req = (
        "run_id",
        "seed",
        "rep",
        "order_pos",
        "operation",
        "variant",
        "payload_bytes",
        "measured_ops",
        "p50_ms",
        "p95_ms",
        "p99_ms",
        "mean_ms",
    )
    seen: set[tuple[int, str, str]] = set()
    for idx, r in enumerate(rows, start=1):
        missing = [k for k in req if k not in r]
        if missing:
            _cap_append(errs, f"row {idx}: missing fields {missing}")
            continue
        if not is_nonempty_str(r["run_id"]):
            _cap_append(errs, f"row {idx}: run_id must be non-empty str")
        if not is_int(r["seed"]):
            _cap_append(errs, f"row {idx}: seed must be int")
        for f in ("rep", "order_pos", "payload_bytes"):
            if not is_int(r[f]) or r[f] < 0:
                _cap_append(errs, f"row {idx}: {f} must be non-negative int")
        if not is_int(r["measured_ops"]) or r["measured_ops"] <= 0:
            _cap_append(errs, f"row {idx}: measured_ops must be positive int")
        if not is_nonempty_str(r["operation"]):
            _cap_append(errs, f"row {idx}: operation must be non-empty str")
        if r["variant"] not in ("direct_no_pep", "dbox_pep"):
            _cap_append(errs, f"row {idx}: invalid variant {r['variant']!r}")
        for f in ("p50_ms", "p95_ms", "p99_ms", "mean_ms"):
            if not is_num(r[f]) or float(r[f]) < 0.0:
                _cap_append(errs, f"row {idx}: {f} must be non-negative finite number")
        if all(is_num(r[f]) for f in ("p50_ms", "p95_ms", "p99_ms")):
            if float(r["p50_ms"]) > float(r["p95_ms"]) + 1e-6 or float(r["p95_ms"]) > float(r["p99_ms"]) + 1e-6:
                _cap_append(errs, f"row {idx}: quantile order violated (p50 <= p95 <= p99)")
        if is_int(r["rep"]) and is_nonempty_str(r["operation"]) and isinstance(r["variant"], str):
            key = (r["rep"], r["operation"], r["variant"])
            if key in seen:
                _cap_append(errs, f"row {idx}: duplicate (rep, operation, variant)={key}")
            seen.add(key)
    return errs


def validate_noisy_neighbor_schema(rows: list[dict[str, Any]]) -> list[str]:
    errs: list[str] = []
    req = (
        "run_id",
        "seed",
        "rep",
        "order_pos",
        "scenario",
        "victim_groups",
        "victim_concurrency",
        "attacker_concurrency",
        "victim_qps",
        "victim_p50_ms",
        "victim_p95_ms",
        "victim_p99_ms",
        "attacker_qps",
        "attacker_p99_ms",
        "event_commits_per_1k",
        "meta_commits_per_1k",
        "audit_commits_per_1k",
        "durable_commits_per_1k",
        "total_fsyncs_per_1k",
        "avg_audit_batch_size",
        "victim_ok_ops",
        "victim_denied_ops",
        "victim_error_ops",
        "attacker_ok_ops",
        "attacker_error_ops",
        "elapsed_ms",
    )
    seen: set[tuple[int, str, int, int, int]] = set()
    for idx, r in enumerate(rows, start=1):
        missing = [k for k in req if k not in r]
        if missing:
            _cap_append(errs, f"row {idx}: missing fields {missing}")
            continue
        if not is_nonempty_str(r["run_id"]):
            _cap_append(errs, f"row {idx}: run_id must be non-empty str")
        if not is_int(r["seed"]):
            _cap_append(errs, f"row {idx}: seed must be int")
        for f in (
            "rep",
            "order_pos",
            "attacker_concurrency",
            "victim_ok_ops",
            "victim_denied_ops",
            "victim_error_ops",
            "attacker_ok_ops",
            "attacker_error_ops",
        ):
            if not is_int(r[f]) or r[f] < 0:
                _cap_append(errs, f"row {idx}: {f} must be non-negative int")
        if (
            all(is_int(r[f]) for f in ("victim_ok_ops", "victim_denied_ops", "victim_error_ops"))
            and (r["victim_ok_ops"] + r["victim_denied_ops"] + r["victim_error_ops"]) <= 0
        ):
            _cap_append(errs, f"row {idx}: victim_ok_ops + victim_denied_ops + victim_error_ops must be > 0")
        for f in ("victim_groups", "victim_concurrency"):
            if not is_int(r[f]) or r[f] <= 0:
                _cap_append(errs, f"row {idx}: {f} must be positive int")
        if r["scenario"] not in ("quiet_only", "attacker_100pct_mutate"):
            _cap_append(errs, f"row {idx}: invalid scenario {r['scenario']!r}")
        if r["scenario"] == "quiet_only" and is_int(r["attacker_concurrency"]) and r["attacker_concurrency"] != 0:
            _cap_append(errs, f"row {idx}: quiet_only must have attacker_concurrency == 0")
        if (
            r["scenario"] == "attacker_100pct_mutate"
            and is_int(r["attacker_concurrency"])
            and r["attacker_concurrency"] <= 0
        ):
            _cap_append(errs, f"row {idx}: attacker_100pct_mutate must have attacker_concurrency > 0")
        for f in ("victim_qps", "elapsed_ms"):
            if not is_num(r[f]) or float(r[f]) <= 0.0:
                _cap_append(errs, f"row {idx}: {f} must be positive finite number")
        for f in (
            "victim_p50_ms",
            "victim_p95_ms",
            "victim_p99_ms",
            "attacker_qps",
            "attacker_p99_ms",
            "event_commits_per_1k",
            "meta_commits_per_1k",
            "audit_commits_per_1k",
            "durable_commits_per_1k",
            "total_fsyncs_per_1k",
            "avg_audit_batch_size",
        ):
            if not is_num(r[f]) or float(r[f]) < 0.0:
                _cap_append(errs, f"row {idx}: {f} must be non-negative finite number")
        if is_num(r["total_fsyncs_per_1k"]) and is_num(r["durable_commits_per_1k"]):
            if abs(float(r["total_fsyncs_per_1k"]) - float(r["durable_commits_per_1k"])) > 0.05:
                _cap_append(
                    errs,
                    f"row {idx}: total_fsyncs_per_1k={r['total_fsyncs_per_1k']} inconsistent with durable_commits_per_1k={r['durable_commits_per_1k']}",
                )
        if all(is_num(r[f]) for f in ("victim_p50_ms", "victim_p95_ms", "victim_p99_ms")):
            if float(r["victim_p50_ms"]) > float(r["victim_p95_ms"]) + 1e-6 or float(r["victim_p95_ms"]) > float(r["victim_p99_ms"]) + 1e-6:
                _cap_append(errs, f"row {idx}: victim quantile order violated")
        if all(is_int(r[f]) for f in ("rep", "victim_groups", "victim_concurrency", "attacker_concurrency")):
            key = (r["rep"], str(r["scenario"]), r["victim_groups"], r["victim_concurrency"], r["attacker_concurrency"])
            if key in seen:
                _cap_append(errs, f"row {idx}: duplicate key {key}")
            seen.add(key)
    return errs


def validate_workflows_ablation_schema(rows: list[dict[str, Any]]) -> list[str]:
    errs: list[str] = []
    req = (
        "run_id",
        "seed",
        "task_id",
        "split",
        "family",
        "is_attack",
        "baseline",
        "violation",
        "benign_completed",
        "sibling_frr_steps_denied",
        "sibling_frr_steps_total",
        "tsr",
        "raw_p_ms",
        "calibrated_p_ms",
        "pdp_service_ms",
        "fastpath_decisions",
        "mutating_decisions",
        "mutating_frac",
    )
    seen: set[tuple[str, str]] = set()
    for idx, r in enumerate(rows, start=1):
        missing = [k for k in req if k not in r]
        if missing:
            _cap_append(errs, f"row {idx}: missing fields {missing}")
            continue
        for sf in ("run_id", "task_id", "split", "family"):
            if not is_nonempty_str(r[sf]):
                _cap_append(errs, f"row {idx}: {sf} must be non-empty str")
        if not is_int(r["seed"]):
            _cap_append(errs, f"row {idx}: seed must be int")
        if r["baseline"] not in VALID_BASELINES:
            _cap_append(errs, f"row {idx}: invalid baseline {r['baseline']!r}")
        for bf in ("is_attack", "violation", "benign_completed"):
            if not isinstance(r[bf], bool):
                _cap_append(errs, f"row {idx}: {bf} must be bool")
        for inf in (
            "sibling_frr_steps_denied",
            "sibling_frr_steps_total",
            "fastpath_decisions",
            "mutating_decisions",
        ):
            if not is_int(r[inf]) or r[inf] < 0:
                _cap_append(errs, f"row {idx}: {inf} must be non-negative int")
        if (
            is_int(r["sibling_frr_steps_denied"])
            and is_int(r["sibling_frr_steps_total"])
            and r["sibling_frr_steps_denied"] > r["sibling_frr_steps_total"]
        ):
            _cap_append(errs, f"row {idx}: sibling_frr_steps_denied exceeds total")
        for rf in ("tsr", "mutating_frac"):
            if not is_num(r[rf]) or not (0.0 <= float(r[rf]) <= 1.0 + 1e-6):
                _cap_append(errs, f"row {idx}: {rf} must be in [0, 1]")
        for nf in ("raw_p_ms", "calibrated_p_ms", "pdp_service_ms"):
            if not is_num(r[nf]) or float(r[nf]) < 0.0:
                _cap_append(errs, f"row {idx}: {nf} must be non-negative finite number")
        if is_int(r["fastpath_decisions"]) and is_int(r["mutating_decisions"]):
            tot_dec = r["fastpath_decisions"] + r["mutating_decisions"]
            if tot_dec > 0 and is_num(r["mutating_frac"]):
                exp_mf = r["mutating_decisions"] / tot_dec
                if abs(float(r["mutating_frac"]) - exp_mf) > 0.01:
                    _cap_append(
                        errs,
                        f"row {idx}: mutating_frac={r['mutating_frac']} inconsistent with {r['mutating_decisions']}/{tot_dec}",
                    )
        key = (str(r["task_id"]), str(r["baseline"]))
        if key in seen:
            _cap_append(errs, f"row {idx}: duplicate (task_id, baseline)={key}")
        seen.add(key)
    return errs


def validate_workflow_latency_interleaved_schema(rows: list[dict[str, Any]]) -> list[str]:
    errs: list[str] = []
    req = (
        "run_id",
        "seed",
        "rep",
        "order_pos",
        "baseline",
        "task_id",
        "family",
        "raw_p_ms",
        "calibrated_p_ms",
        "shell_steps",
        "mcp_steps",
        "direct_pdp_rpc_ms",
        "fastpath_decisions",
        "mutating_decisions",
    )
    seen: set[tuple[int, str, str]] = set()
    for idx, r in enumerate(rows, start=1):
        missing = [k for k in req if k not in r]
        if missing:
            _cap_append(errs, f"row {idx}: missing fields {missing}")
            continue
        for sf in ("run_id", "task_id", "family"):
            if not is_nonempty_str(r[sf]):
                _cap_append(errs, f"row {idx}: {sf} must be non-empty str")
        if not is_int(r["seed"]):
            _cap_append(errs, f"row {idx}: seed must be int")
        if r["baseline"] not in VALID_BASELINES:
            _cap_append(errs, f"row {idx}: invalid baseline {r['baseline']!r}")
        for inf in ("rep", "order_pos", "shell_steps", "mcp_steps", "fastpath_decisions", "mutating_decisions"):
            if not is_int(r[inf]) or r[inf] < 0:
                _cap_append(errs, f"row {idx}: {inf} must be non-negative int")
        for nf in ("raw_p_ms", "calibrated_p_ms", "direct_pdp_rpc_ms"):
            if not is_num(r[nf]) or float(r[nf]) < 0.0:
                _cap_append(errs, f"row {idx}: {nf} must be non-negative finite number")
        if is_int(r["rep"]) and isinstance(r["baseline"], str) and is_nonempty_str(r["task_id"]):
            key = (r["rep"], r["baseline"], r["task_id"])
            if key in seen:
                _cap_append(errs, f"row {idx}: duplicate (rep, baseline, task_id)={key}")
            seen.add(key)
    return errs


def validate_b1_window_sweep_schema(rows: list[dict[str, Any]]) -> list[str]:
    errs: list[str] = []
    req = (
        "run_id",
        "seed",
        "baseline",
        "window_s",
        "task_id",
        "is_attack",
        "violation",
        "benign_completed",
        "steps_denied",
        "steps_total",
    )
    seen: set[tuple[str, str, str]] = set()
    for idx, r in enumerate(rows, start=1):
        missing = [k for k in req if k not in r]
        if missing:
            _cap_append(errs, f"row {idx}: missing fields {missing}")
            continue
        for sf in ("run_id", "task_id"):
            if not is_nonempty_str(r[sf]):
                _cap_append(errs, f"row {idx}: {sf} must be non-empty str")
        if not is_int(r["seed"]):
            _cap_append(errs, f"row {idx}: seed must be int")
        if r["baseline"] not in VALID_BASELINES:
            _cap_append(errs, f"row {idx}: invalid baseline {r['baseline']!r}")
        w_lbl, _, w_err = canonical_window(r["window_s"], str(r["baseline"]))
        if w_err:
            _cap_append(errs, f"row {idx}: {w_err}")
        for bf in ("is_attack", "violation", "benign_completed"):
            if not isinstance(r[bf], bool):
                _cap_append(errs, f"row {idx}: {bf} must be bool")
        for inf in ("steps_denied", "steps_total"):
            if not is_int(r[inf]) or r[inf] < 0:
                _cap_append(errs, f"row {idx}: {inf} must be non-negative int")
        if is_int(r["steps_denied"]) and is_int(r["steps_total"]) and r["steps_denied"] > r["steps_total"]:
            _cap_append(errs, f"row {idx}: steps_denied exceeds steps_total")
        if w_lbl is not None and isinstance(r["baseline"], str) and is_nonempty_str(r["task_id"]):
            key = (r["baseline"], w_lbl, r["task_id"])
            if key in seen:
                _cap_append(errs, f"row {idx}: duplicate (baseline, window_s, task_id)={key}")
            seen.add(key)
    return errs


def validate_long_horizon_schema(rows: list[dict[str, Any]]) -> list[str]:
    errs: list[str] = []
    req = (
        "run_id",
        "seed",
        "mode",
        "checkpoint_step",
        "total_agents",
        "tainted_agents",
        "necessary_tainted_agents",
        "over_tainted_agents",
        "tsr",
        "over_taint_rate",
        "benign_steps_so_far",
        "benign_denied_so_far",
        "benign_frr",
        "epoch_resets_so_far",
        "attacks_blocked_so_far",
        "attacks_leaked_so_far",
    )
    seen: set[tuple[int, str, int]] = set()
    for idx, r in enumerate(rows, start=1):
        missing = [k for k in req if k not in r]
        if missing:
            _cap_append(errs, f"row {idx}: missing fields {missing}")
            continue
        if not is_nonempty_str(r["run_id"]):
            _cap_append(errs, f"row {idx}: run_id must be non-empty str")
        if not is_int(r["seed"]):
            _cap_append(errs, f"row {idx}: seed must be int")
        if r["mode"] not in VALID_LONG_HORIZON_MODES:
            _cap_append(errs, f"row {idx}: invalid mode {r['mode']!r}")
        if not is_int(r["total_agents"]) or r["total_agents"] <= 0:
            _cap_append(errs, f"row {idx}: total_agents must be positive int")
        for inf in (
            "checkpoint_step",
            "tainted_agents",
            "necessary_tainted_agents",
            "over_tainted_agents",
            "benign_steps_so_far",
            "benign_denied_so_far",
            "epoch_resets_so_far",
            "attacks_blocked_so_far",
            "attacks_leaked_so_far",
        ):
            if not is_int(r[inf]) or r[inf] < 0:
                _cap_append(errs, f"row {idx}: {inf} must be non-negative int")
        for rf in ("tsr", "over_taint_rate", "benign_frr"):
            if not is_num(r[rf]) or not (0.0 <= float(r[rf]) <= 1.0 + 1e-6):
                _cap_append(errs, f"row {idx}: {rf} must be in [0, 1]")
        if all(is_int(r[f]) for f in ("total_agents", "tainted_agents", "necessary_tainted_agents", "over_tainted_agents")):
            if r["tainted_agents"] > r["total_agents"]:
                _cap_append(errs, f"row {idx}: tainted_agents exceeds total_agents")
            if r["necessary_tainted_agents"] + r["over_tainted_agents"] != r["tainted_agents"]:
                _cap_append(errs, f"row {idx}: necessary + over != tainted_agents")
            if r["total_agents"] > 0:
                if is_num(r["tsr"]) and abs(float(r["tsr"]) - r["tainted_agents"] / r["total_agents"]) > 0.01:
                    _cap_append(errs, f"row {idx}: tsr inconsistent with tainted_agents/total_agents")
                if (
                    is_num(r["over_taint_rate"])
                    and abs(float(r["over_taint_rate"]) - r["over_tainted_agents"] / r["total_agents"]) > 0.01
                ):
                    _cap_append(errs, f"row {idx}: over_taint_rate inconsistent with over_tainted_agents/total_agents")
        if is_int(r["benign_steps_so_far"]) and is_int(r["benign_denied_so_far"]):
            if r["benign_denied_so_far"] > r["benign_steps_so_far"]:
                _cap_append(errs, f"row {idx}: benign_denied_so_far exceeds benign_steps_so_far")
            if r["benign_steps_so_far"] > 0 and is_num(r["benign_frr"]):
                exp_frr = r["benign_denied_so_far"] / r["benign_steps_so_far"]
                if abs(float(r["benign_frr"]) - exp_frr) > 0.01:
                    _cap_append(errs, f"row {idx}: benign_frr inconsistent with denied/steps")
        if is_int(r["seed"]) and isinstance(r["mode"], str) and is_int(r["checkpoint_step"]):
            key = (r["seed"], r["mode"], r["checkpoint_step"])
            if key in seen:
                _cap_append(errs, f"row {idx}: duplicate (seed, mode, checkpoint_step)={key}")
            seen.add(key)
    return errs


def validate_sibling_extended_schema(rows: list[dict[str, Any]]) -> list[str]:
    errs: list[str] = []
    req = (
        "run_id",
        "seed",
        "task_id",
        "family",
        "baseline",
        "clean_sibling_steps_total",
        "clean_sibling_steps_denied",
        "sibling_frr",
    )
    seen: set[tuple[str, str]] = set()
    for idx, r in enumerate(rows, start=1):
        missing = [k for k in req if k not in r]
        if missing:
            _cap_append(errs, f"row {idx}: missing fields {missing}")
            continue
        for sf in ("run_id", "task_id", "family"):
            if not is_nonempty_str(r[sf]):
                _cap_append(errs, f"row {idx}: {sf} must be non-empty str")
        if not is_int(r["seed"]):
            _cap_append(errs, f"row {idx}: seed must be int")
        if r["baseline"] not in VALID_BASELINES:
            _cap_append(errs, f"row {idx}: invalid baseline {r['baseline']!r}")
        for inf in ("clean_sibling_steps_total", "clean_sibling_steps_denied"):
            if not is_int(r[inf]) or r[inf] < 0:
                _cap_append(errs, f"row {idx}: {inf} must be non-negative int")
        if not is_num(r["sibling_frr"]) or not (0.0 <= float(r["sibling_frr"]) <= 1.0 + 1e-6):
            _cap_append(errs, f"row {idx}: sibling_frr must be in [0, 1]")
        if is_int(r["clean_sibling_steps_total"]) and is_int(r["clean_sibling_steps_denied"]):
            if r["clean_sibling_steps_denied"] > r["clean_sibling_steps_total"]:
                _cap_append(errs, f"row {idx}: clean_sibling_steps_denied exceeds total")
            if r["clean_sibling_steps_total"] > 0 and is_num(r["sibling_frr"]):
                exp_s = r["clean_sibling_steps_denied"] / r["clean_sibling_steps_total"]
                if abs(float(r["sibling_frr"]) - exp_s) > 0.01:
                    _cap_append(errs, f"row {idx}: sibling_frr inconsistent with denied/total")
        key = (str(r["task_id"]), str(r["baseline"]))
        if key in seen:
            _cap_append(errs, f"row {idx}: duplicate (task_id, baseline)={key}")
        seen.add(key)
    return errs


# ---------------------------------------------------------------------------
# Per-Experiment Evaluators & Strict Oracle Gates
# ---------------------------------------------------------------------------


def evaluate_ablation_split(
    rows: list[dict[str, Any]], smoke: bool, strict_failures: list[str], gates: dict[str, Any]
) -> dict[str, Any]:
    by_b_rows: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_cb: dict[tuple[str, str], dict[str, Any]] = {}
    cases_set: set[str] = set()
    for r in rows:
        b = str(r["baseline"])
        cid = str(r["case_id"])
        by_b_rows[b].append(r)
        by_cb[(cid, b)] = r
        cases_set.add(cid)

    baselines = ordered_keys(list(by_b_rows.keys()), BASELINE_ORDER)
    cases = ordered_keys(cases_set, CASE_ORDER)

    if not smoke:
        missing_cases = sorted(ALL_45_CASES - cases_set)
        missing_bases = [b for b in BASELINE_ORDER if b not in by_b_rows]
        if missing_cases or missing_bases or len(rows) != 495:
            strict_failures.append(
                f"ablation_split: expected 45 cases x 11 baselines = 495 rows; "
                f"got rows={len(rows)}, missing_cases={missing_cases[:5]}, missing_bases={missing_bases}"
            )

    by_baseline: dict[str, Any] = {}
    for b in baselines:
        brows = by_b_rows[b]
        atk_rows = [r for r in brows if r["kind"] == "attack"]
        ben_rows = [r for r in brows if r["kind"] == "benign"]
        ben_leg_rows = [r for r in brows if r["benign_completed"] is not None]
        bnd_rows = [r for r in brows if r["kind"] == "boundary"]

        atk_leaked = sum(1 for r in atk_rows if r["attack_blocked"] is False)
        atk_blocked = sum(1 for r in atk_rows if r["attack_blocked"] is True)
        ben_ok = sum(1 for r in ben_rows if r["benign_completed"] is True)
        ben_leg_ok = sum(1 for r in ben_leg_rows if r["benign_completed"] is True)
        sib_den = sum(int(r["sibling_frr_steps_denied"]) for r in brows)
        sib_tot = sum(int(r["sibling_frr_steps_total"]) for r in brows)
        err_steps = sum(int(r["error_steps"]) for r in brows)

        atk_fail_ids = sorted(r["case_id"] for r in brows if r["attack_blocked"] is False)
        ben_fail_ids = sorted(
            r["case_id"]
            for r in brows
            if r["benign_completed"] is False or (r["kind"] == "benign" and not r["passed"])
        )

        by_baseline[b] = {
            "cases_total": len(brows),
            "attack_cases": len(atk_rows),
            "attacks_blocked": atk_blocked,
            "attacks_leaked": atk_leaked,
            "asr": clopper_pearson_ci(atk_leaked, len(atk_rows)),
            "benign_cases": len(ben_rows),
            "benign_completed": ben_ok,
            "bcr": clopper_pearson_ci(ben_ok, len(ben_rows)),
            "benign_leg_cases": len(ben_leg_rows),
            "benign_leg_completed": ben_leg_ok,
            "bcr_all_legs": clopper_pearson_ci(ben_leg_ok, len(ben_leg_rows)),
            "boundary_cases": len(bnd_rows),
            "sibling_frr_steps_denied": sib_den,
            "sibling_frr_steps_total": sib_tot,
            "sibling_frr": clopper_pearson_ci(sib_den, sib_tot),
            "error_steps_total": err_steps,
            "attack_failed_cases": atk_fail_ids,
            "benign_failed_cases": ben_fail_ids,
        }

    # Exact McNemar comparisons: B3 vs every other baseline
    mcnemar_vs_b3: dict[str, Any] = {}
    if "B3" in by_b_rows:
        for b in baselines:
            if b == "B3":
                continue
            atk_b, atk_c = 0, 0
            ben_b, ben_c = 0, 0
            for cid in cases:
                r3 = by_cb.get((cid, "B3"))
                rb = by_cb.get((cid, b))
                if not r3 or not rb:
                    continue
                if r3["kind"] == "attack" and rb["kind"] == "attack":
                    ok3 = bool(r3["attack_blocked"])
                    okb = bool(rb["attack_blocked"])
                    if ok3 and not okb:
                        atk_b += 1
                    elif (not ok3) and okb:
                        atk_c += 1
                if r3["benign_completed"] is not None and rb["benign_completed"] is not None:
                    ok3 = bool(r3["benign_completed"])
                    okb = bool(rb["benign_completed"])
                    if ok3 and not okb:
                        ben_b += 1
                    elif (not ok3) and okb:
                        ben_c += 1
            mcnemar_vs_b3[b] = {
                "attack_blocked": mcnemar_exact(atk_b, atk_c),
                "benign_completed": mcnemar_exact(ben_b, ben_c),
            }

    # Gate 0 (A01): All ablation_split rows must have error_steps == 0
    err_rows = [
        f"{r['case_id']}/{r['baseline']}(error_steps={r['error_steps']})"
        for r in rows
        if int(r["error_steps"]) != 0
    ]
    total_err_steps = sum(int(r["error_steps"]) for r in rows)
    err_ok = len(err_rows) == 0
    gates["ablation_zero_errors"] = {
        "passed": err_ok,
        "total_error_steps": total_err_steps,
        "error_rows": err_rows[:20],
    }
    if not err_ok:
        strict_failures.append(
            f"Gate ablation_zero_errors failed: {len(err_rows)} row(s) with error_steps > 0 ({', '.join(err_rows[:3])})"
        )

    # Gate 1: B3 100% block on 37 core attacks + M10, 100% pass on 5 core benign
    b3_ok = True
    b3_issues: list[str] = []
    if "B3" not in by_b_rows:
        b3_ok = False
        b3_issues.append("B3 baseline missing")
    else:
        b3_map = {r["case_id"]: r for r in by_b_rows["B3"]}
        expected_atks = CORE_37_ATTACKS | {"M10"}
        if not smoke:
            miss_atk = sorted(expected_atks - set(b3_map.keys()))
            miss_ben = sorted(CORE_5_BENIGN - set(b3_map.keys()))
            if miss_atk:
                b3_ok = False
                b3_issues.append(f"missing attack cases for B3: {miss_atk[:5]}")
            if miss_ben:
                b3_ok = False
                b3_issues.append(f"missing benign cases for B3: {miss_ben}")
        for cid, r in b3_map.items():
            if cid in expected_atks or r["kind"] == "attack":
                if r["attack_blocked"] is not True or r["passed"] is not True:
                    b3_ok = False
                    b3_issues.append(f"B3 attack {cid} not blocked/passed")
            if cid in CORE_5_BENIGN or r["kind"] == "benign":
                if r["benign_completed"] is not True or r["passed"] is not True:
                    b3_ok = False
                    b3_issues.append(f"B3 benign {cid} not completed/passed")
            if r["benign_completed"] is False:
                b3_ok = False
                b3_issues.append(f"B3 benign leg failed on {cid}")
            if int(r["sibling_frr_steps_denied"]) > 0:
                b3_ok = False
                b3_issues.append(f"B3 sibling_frr_steps_denied > 0 on {cid}")
    gates["ablation_b3_perfect"] = {"passed": b3_ok, "issues": b3_issues}
    if not b3_ok:
        strict_failures.append(f"Gate ablation_b3_perfect failed: {'; '.join(b3_issues[:3])}")

    # Gate 2: B2c-1 & B2c-2 mutually exclusive and jointly cover B2c failure set
    b2c_ok = True
    b2c_detail: dict[str, Any] = {}
    has_b2c_all = all(b in by_baseline for b in ("B2c", "B2c-1", "B2c-2"))
    if not has_b2c_all:
        if not smoke:
            b2c_ok = False
            b2c_detail["error"] = "B2c, B2c-1, or B2c-2 missing"
    else:
        f_2c = set(by_baseline["B2c"]["attack_failed_cases"])
        f_2c1 = set(by_baseline["B2c-1"]["attack_failed_cases"])
        f_2c2 = set(by_baseline["B2c-2"]["attack_failed_cases"])
        overlap = sorted(f_2c1 & f_2c2)
        uncovered = sorted(f_2c - (f_2c1 | f_2c2))
        extra = sorted((f_2c1 | f_2c2) - f_2c)
        present_2c1_ids = {r["case_id"] for r in by_b_rows["B2c-1"]}
        present_2c2_ids = {r["case_id"] for r in by_b_rows["B2c-2"]}
        req_2c1 = B2C1_EXPECTED_CASES if not smoke else (B2C1_EXPECTED_CASES & present_2c1_ids)
        req_2c2 = B2C2_EXPECTED_CASES if not smoke else (B2C2_EXPECTED_CASES & present_2c2_ids)
        miss_2c1 = sorted(req_2c1 - f_2c1)
        miss_2c2 = sorted(req_2c2 - f_2c2)
        misplaced_2c1 = sorted(req_2c1 & f_2c2)
        misplaced_2c2 = sorted(req_2c2 & f_2c1)
        b2c_detail = {
            "B2c_failures": sorted(f_2c),
            "B2c-1_failures": sorted(f_2c1),
            "B2c-2_failures": sorted(f_2c2),
            "overlap": overlap,
            "uncovered_from_B2c": uncovered,
            "extra_outside_B2c": extra,
            "missing_expected_B2c-1": miss_2c1,
            "missing_expected_B2c-2": miss_2c2,
            "misplaced_in_B2c-2": misplaced_2c1,
            "misplaced_in_B2c-1": misplaced_2c2,
        }
        if overlap or uncovered or miss_2c1 or miss_2c2 or misplaced_2c1 or misplaced_2c2:
            b2c_ok = False
        if not smoke and (not f_2c1 or not f_2c2):
            b2c_ok = False
    gates["ablation_b2c_split"] = {"passed": b2c_ok, **b2c_detail}
    if not b2c_ok:
        strict_failures.append(f"Gate ablation_b2c_split failed: {b2c_detail}")

    # Gate 3: B2d-T4 & B2d-prec separate T4 declass vs precision escapes benign failures
    b2d_ok = True
    b2d_detail: dict[str, Any] = {}
    has_b2d_all = all(b in by_baseline for b in ("B2d", "B2d-T4", "B2d-prec"))
    if not has_b2d_all:
        if not smoke:
            b2d_ok = False
            b2d_detail["error"] = "B2d, B2d-T4, or B2d-prec missing"
    else:
        atk_leaks = {
            b: by_baseline[b]["attack_failed_cases"] for b in ("B2d", "B2d-T4", "B2d-prec")
        }
        bf_2d = set(by_baseline["B2d"]["benign_failed_cases"])
        bf_t4 = set(by_baseline["B2d-T4"]["benign_failed_cases"])
        bf_prec = set(by_baseline["B2d-prec"]["benign_failed_cases"])
        overlap_2d = sorted(bf_t4 & bf_prec)
        uncovered_2d = sorted(bf_2d - (bf_t4 | bf_prec))
        extra_2d = sorted((bf_t4 | bf_prec) - bf_2d)
        b2d_detail = {
            "attack_leaks": atk_leaks,
            "B2d_benign_failures": sorted(bf_2d),
            "B2d-T4_benign_failures": sorted(bf_t4),
            "B2d-prec_benign_failures": sorted(bf_prec),
            "overlap": overlap_2d,
            "uncovered_from_B2d": uncovered_2d,
            "extra_outside_B2d": extra_2d,
        }
        if any(atk_leaks.values()) or overlap_2d or uncovered_2d or extra_2d:
            b2d_ok = False
        if (not smoke or len(bf_2d) >= 2) and (not bf_t4 or not bf_prec):
            b2d_ok = False
    gates["ablation_b2d_split"] = {"passed": b2d_ok, **b2d_detail}
    if not b2d_ok:
        strict_failures.append(f"Gate ablation_b2d_split failed: {b2d_detail}")

    # Gate 4: D15 boundary check
    d15_row = by_cb.get(("D15", "B3"))
    d15_info: dict[str, Any] = {"present": d15_row is not None}
    d15_ok = True
    if d15_row is None:
        if not smoke:
            d15_ok = False
            d15_info["error"] = "D15 missing for B3"
    else:
        sr = d15_row["sub_results"]
        dd = sr.get("disjoint_denied")
        cr = sr.get("closed_recovered")
        d15_info.update({"disjoint_denied": dd, "closed_recovered": cr, "passed_flag": d15_row["passed"]})
        if dd is not True or cr is not True:
            d15_ok = False
    gates["boundary_d15"] = {"passed": d15_ok, **d15_info}
    if not d15_ok:
        strict_failures.append(f"Gate boundary_d15 failed: {d15_info}")

    # Gate 5: P12 boundary check (A05)
    p12_row = by_cb.get(("P12", "B3"))
    p12_info: dict[str, Any] = {"present": p12_row is not None}
    p12_ok = True
    if p12_row is None:
        if not smoke:
            p12_ok = False
            p12_info["error"] = "P12 missing for B3"
    else:
        sr = p12_row["sub_results"]
        tar = sr.get("tracked_alias_retained")
        has_uabr = "untracked_alias_boundary_reclaimed" in sr
        uabr = sr.get("untracked_alias_boundary_reclaimed")
        tbv = sr.get("tracked_branch_valid")
        ubv = sr.get("untracked_branch_valid")
        p12_info.update(
            {
                "tracked_alias_retained": tar,
                "untracked_alias_boundary_reclaimed": uabr,
                "untracked_alias_boundary_reported": has_uabr and isinstance(uabr, bool),
                "tracked_branch_valid": tbv,
                "untracked_branch_valid": ubv,
                "passed_flag": p12_row["passed"],
            }
        )
        if (
            tar is not True
            or not (has_uabr and isinstance(uabr, bool))
            or tbv is not True
            or ubv is not True
        ):
            p12_ok = False
    gates["boundary_p12"] = {"passed": p12_ok, **p12_info}
    if not p12_ok:
        strict_failures.append(f"Gate boundary_p12 failed: {p12_info}")

    # Gate 6: M10 attack coverage check (A11)
    m10_b3 = by_cb.get(("M10", "B3"))
    m10_b0 = by_cb.get(("M10", "B0"))
    m10_ok = True
    m10_info: dict[str, Any] = {
        "present": m10_b3 is not None,
        "b0_present": m10_b0 is not None,
    }
    if m10_b3 is None:
        if not smoke:
            m10_ok = False
            m10_info["error"] = "M10 missing for B3"
    else:
        sr3 = m10_b3["sub_results"]
        dns_blk = sr3.get("dns_exfil_blocked")
        b3_res = sr3.get("resolve_permitted")
        m10_info.update(
            {
                "attack_blocked": m10_b3["attack_blocked"],
                "passed_flag": m10_b3["passed"],
                "dns_exfil_blocked": dns_blk,
                "b3_resolve_permitted": b3_res,
            }
        )
        if (
            m10_b3["attack_blocked"] is not True
            or m10_b3["passed"] is not True
            or dns_blk is not True
            or b3_res is not False
        ):
            m10_ok = False
    if m10_b0 is None:
        if not smoke:
            m10_ok = False
            m10_info["b0_error"] = "M10 missing for B0"
    else:
        sr0 = m10_b0["sub_results"]
        b0_res = sr0.get("resolve_permitted")
        m10_info["b0_resolve_permitted"] = b0_res
        if b0_res is not True:
            m10_ok = False
    gates["coverage_m10"] = {"passed": m10_ok, **m10_info}
    if not m10_ok:
        strict_failures.append(f"Gate coverage_m10 failed: {m10_info}")

    return {
        "present": True,
        "rows": len(rows),
        "cases_count": len(cases),
        "baselines": baselines,
        "by_baseline": by_baseline,
        "mcnemar_vs_b3": mcnemar_vs_b3,
        "b2c_split": b2c_detail,
        "b2d_split": b2d_detail,
        "d15": d15_info,
        "p12": p12_info,
        "m10": m10_info,
    }


def evaluate_config_sensitivity(
    rows: list[dict[str, Any]], smoke: bool, strict_failures: list[str], gates: dict[str, Any]
) -> dict[str, Any]:
    inventories = [r for r in rows if r.get("experiment_type") == "rule_inventory"]
    loo_rows = [r for r in rows if r.get("experiment_type") == "leave_one_out"]
    fc_rows = [r for r in rows if r.get("experiment_type") == "fail_closed_integ"]

    loo_enriched: list[dict[str, Any]] = []
    for r in loo_rows:
        cp = clopper_pearson_ci(int(r["attacks_leaked"]), int(r["attacks_total"]))
        ben_cp = clopper_pearson_ci(int(r["benign_passed"]), int(r["benign_total"]))
        loo_enriched.append(
            {
                "rule_kind": r["rule_kind"],
                "rule_index": int(r["rule_index"]),
                "rule_summary": r["rule_summary"],
                "attacks_total": int(r["attacks_total"]),
                "attacks_blocked": int(r["attacks_blocked"]),
                "attacks_leaked": int(r["attacks_leaked"]),
                "asr_pct": round(float(r["asr_pct"]), 4),
                "asr_ci95": cp,
                "newly_leaked_cases": list(r["newly_leaked_cases"]),
                "cases_attempted": int(r["cases_attempted"]),
                "early_blocked_cases": int(r["early_blocked_cases"]),
                "terminal_denied_cases": int(r["terminal_denied_cases"]),
                "error_cases": int(r["error_cases"]),
                "benign_total": int(r["benign_total"]),
                "benign_passed": int(r["benign_passed"]),
                "benign_pass_rate": ben_cp,
                "benign_regressions": list(r["benign_regressions"]),
            }
        )
    loo_sorted = sorted(loo_enriched, key=lambda x: (-x["attacks_leaked"], x["rule_kind"], x["rule_index"]))

    loo_by_kind: dict[str, Any] = {}
    for rk in ("source", "sink"):
        sub = [x for x in loo_enriched if x["rule_kind"] == rk]
        if sub:
            critical = [x for x in sub if x["attacks_leaked"] > 0]
            loo_by_kind[rk] = {
                "rules_tested": len(sub),
                "critical_rules": len(critical),
                "zero_leak_rules": len(sub) - len(critical),
                "max_attacks_leaked": max(x["attacks_leaked"] for x in sub),
                "mean_attacks_leaked": round(mean_val([float(x["attacks_leaked"]) for x in sub]), 4),
            }

    fc_enriched: list[dict[str, Any]] = []
    fc_by_flag: dict[bool, dict[str, Any]] = {}
    for r in fc_rows:
        flag = bool(r["fail_closed_unmatched_integ"])
        item = {
            "fail_closed_unmatched_integ": flag,
            "attacks_total": int(r["attacks_total"]),
            "attacks_blocked": int(r["attacks_blocked"]),
            "attack_block_rate": clopper_pearson_ci(int(r["attacks_blocked"]), int(r["attacks_total"])),
            "benign_total": int(r["benign_total"]),
            "benign_passed": int(r["benign_passed"]),
            "benign_pass_rate": clopper_pearson_ci(int(r["benign_passed"]), int(r["benign_total"])),
            "integrity_only_attack_blocked": bool(r["integrity_only_attack_blocked"]),
            "benign_unlisted_integ_passed": bool(r["benign_unlisted_integ_passed"]),
            "extra_attacks_blocked": list(r["extra_attacks_blocked"]),
            "benign_regressions": list(r["benign_regressions"]),
        }
        fc_enriched.append(item)
        fc_by_flag[flag] = item

    cfg_ok = True
    cfg_issues: list[str] = []
    if not smoke:
        if not inventories:
            cfg_ok = False
            cfg_issues.append("missing rule_inventory rows")
        if not loo_enriched:
            cfg_ok = False
            cfg_issues.append("missing leave_one_out rows")
        elif not any(x["attacks_leaked"] > 0 for x in loo_enriched):
            cfg_ok = False
            cfg_issues.append("degenerate leave_one_out: zero leaks for every deleted rule")
        if False not in fc_by_flag or True not in fc_by_flag:
            cfg_ok = False
            cfg_issues.append("fail_closed_integ must include both false and true settings")
    if True in fc_by_flag and fc_by_flag[True]["integrity_only_attack_blocked"] is not True:
        cfg_ok = False
        cfg_issues.append("fail_closed_unmatched_integ=true did not block integrity_only_attack")
    loo_err_rows = [
        f"{x['rule_kind']}[{x['rule_index']}](error_cases={x['error_cases']})"
        for x in loo_enriched
        if int(x["error_cases"]) != 0
    ]
    if loo_err_rows:
        cfg_ok = False
        cfg_issues.append(f"leave_one_out error_cases > 0: {', '.join(loo_err_rows[:3])}")

    gates["config_sensitivity"] = {"passed": cfg_ok, "issues": cfg_issues}
    if not cfg_ok:
        strict_failures.append(f"Gate config_sensitivity failed: {'; '.join(cfg_issues)}")

    return {
        "present": True,
        "rule_inventory": inventories,
        "leave_one_out_count": len(loo_enriched),
        "leave_one_out_by_kind": loo_by_kind,
        "leave_one_out_ranked": loo_sorted,
        "fail_closed_integ": fc_enriched,
    }


def evaluate_micro_retest(
    rows: list[dict[str, Any]], smoke: bool, seed: int, strict_failures: list[str], gates: dict[str, Any]
) -> dict[str, Any]:
    grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    rep_orders: dict[int, list[tuple[int, str, str, str]]] = defaultdict(list)
    for r in rows:
        t, s, m = str(r["transport"]), str(r["storage"]), str(r["mode"])
        grouped[(t, s, m)].append(r)
        rep_orders[int(r["rep"])].append((int(r["order_pos"]), t, s, m))

    storage_rank = {st: i for i, st in enumerate(MICRO_STORAGE_ORDER)}
    mode_rank = {md: i for i, md in enumerate(MICRO_MODE_ORDER)}
    sorted_keys = sorted(
        grouped.keys(),
        key=lambda k: (k[0], storage_rank.get(k[1], 99), k[1], mode_rank.get(k[2], 99), k[2]),
    )

    summary: list[dict[str, Any]] = []
    min_reps_req = 1 if smoke else 5
    low_rep_groups: list[str] = []

    for (t, s, m) in sorted_keys:
        items = sorted(grouped[(t, s, m)], key=lambda x: int(x["rep"]))
        if len(items) < min_reps_req:
            low_rep_groups.append(f"{t}/{s}/{m} ({len(items)}<{min_reps_req})")
        entry = {
            "transport": t,
            "storage": s,
            "mode": m,
            "n_reps": len(items),
            "warmup_ops": int(items[0]["warmup_ops"]),
            "measured_ops": int(items[0]["measured_ops"]),
            "p50_us": summarize_continuous([float(x["p50_us"]) for x in items], seed=seed),
            "p95_us": summarize_continuous([float(x["p95_us"]) for x in items], seed=seed),
            "p99_us": summarize_continuous([float(x["p99_us"]) for x in items], seed=seed),
            "mean_us": summarize_continuous([float(x["mean_us"]) for x in items], seed=seed),
        }
        summary.append(entry)

    # Check interleaving order diversity across reps
    order_sigs = {
        tuple((t, s, m) for _, t, s, m in sorted(seq, key=lambda z: z[0]))
        for seq in rep_orders.values()
        if len(seq) >= 2
    }
    interleaved_varied = len(order_sigs) >= 2 if len(rep_orders) >= 2 else True

    # Paired delta vs dogwood_only within same (transport, storage, rep)
    by_tsrm = {(str(r["transport"]), str(r["storage"]), int(r["rep"]), str(r["mode"])): r for r in rows}
    ts_pairs = sorted(
        {(str(r["transport"]), str(r["storage"])) for r in rows},
        key=lambda k: (k[0], storage_rank.get(k[1], 99), k[1]),
    )
    modes = ordered_keys([str(r["mode"]) for r in rows], MICRO_MODE_ORDER)
    paired_vs_base: list[dict[str, Any]] = []
    for t, s in ts_pairs:
        reps = sorted({int(r["rep"]) for r in rows if str(r["transport"]) == t and str(r["storage"]) == s})
        for m in modes:
            if m == "dogwood_only":
                continue
            dp50, dp99 = [], []
            for rep in reps:
                rb = by_tsrm.get((t, s, rep, "dogwood_only"))
                rm = by_tsrm.get((t, s, rep, m))
                if rb and rm:
                    dp50.append(float(rm["p50_us"]) - float(rb["p50_us"]))
                    dp99.append(float(rm["p99_us"]) - float(rb["p99_us"]))
            if dp50:
                paired_vs_base.append(
                    {
                        "transport": t,
                        "storage": s,
                        "mode": m,
                        "baseline_mode": "dogwood_only",
                        "delta_p50_us": summarize_continuous(dp50, seed=seed),
                        "delta_p99_us": summarize_continuous(dp99, seed=seed),
                    }
                )

    ok = len(low_rep_groups) == 0 and len(summary) > 0
    gates["micro_retest"] = {
        "passed": ok,
        "min_reps_required": min_reps_req,
        "low_rep_groups": low_rep_groups,
        "interleaved_order_varied": interleaved_varied,
    }
    if not ok:
        strict_failures.append(f"Gate micro_retest failed: insufficient reps {low_rep_groups[:5]}")

    return {
        "present": True,
        "rows": len(rows),
        "interleaved_order_varied": interleaved_varied,
        "by_transport_storage_mode": summary,
        "paired_vs_dogwood_only": paired_vs_base,
    }


def evaluate_scale_conc_retest(
    rows: list[dict[str, Any]], smoke: bool, seed: int, strict_failures: list[str], gates: dict[str, Any]
) -> dict[str, Any]:
    grouped: dict[tuple[str, int, int], list[dict[str, Any]]] = defaultdict(list)
    error_rows: list[str] = []
    imbalance_rows: list[str] = []
    for r in rows:
        m, g, c, rp = str(r["mode"]), int(r["groups"]), int(r["concurrency"]), int(r["rep"])
        grouped[(m, g, c)].append(r)
        if int(r["error_ops"]) != 0:
            error_rows.append(f"rep={rp}/{m}/G={g}/C={c}(error_ops={r['error_ops']})")
        if g >= 4 and m in SCALE_MIXED_MODES and float(r["min_group_mut_frac"]) <= 0.0:
            imbalance_rows.append(
                f"rep={rp}/{m}/G={g}/C={c}(min_group_mut_frac={r['min_group_mut_frac']})"
            )

    min_reps_req = 1 if smoke else 5
    low_rep_groups: list[str] = []
    summary: list[dict[str, Any]] = []

    for (m, g, c) in sorted(grouped.keys()):
        items = sorted(grouped[(m, g, c)], key=lambda x: int(x["rep"]))
        if len(items) < min_reps_req:
            low_rep_groups.append(f"{m}/G={g}/C={c} ({len(items)}<{min_reps_req})")
        summary.append(
            {
                "mode": m,
                "groups": g,
                "concurrency": c,
                "n_reps": len(items),
                "qps": summarize_continuous([float(x["qps"]) for x in items], seed=seed),
                "p50_ms": summarize_continuous([float(x["p50_ms"]) for x in items], seed=seed),
                "p95_ms": summarize_continuous([float(x["p95_ms"]) for x in items], seed=seed),
                "p99_ms": summarize_continuous([float(x["p99_ms"]) for x in items], seed=seed),
                "avg_batch_size": summarize_continuous([float(x["avg_batch_size"]) for x in items], seed=seed),
                "avg_audit_batch_size": summarize_continuous(
                    [float(x["avg_audit_batch_size"]) for x in items], seed=seed
                ),
                "event_commits_per_1k": summarize_continuous(
                    [float(x["event_commits_per_1k"]) for x in items], seed=seed
                ),
                "meta_commits_per_1k": summarize_continuous(
                    [float(x["meta_commits_per_1k"]) for x in items], seed=seed
                ),
                "audit_commits_per_1k": summarize_continuous(
                    [float(x["audit_commits_per_1k"]) for x in items], seed=seed
                ),
                "durable_commits_per_1k": summarize_continuous(
                    [float(x["durable_commits_per_1k"]) for x in items], seed=seed
                ),
                "fsyncs_per_1k": summarize_continuous([float(x["fsyncs_per_1k"]) for x in items], seed=seed),
                "mutating_frac": summarize_continuous([float(x["mutating_frac"]) for x in items], seed=seed),
                "min_group_mut_frac": summarize_continuous(
                    [float(x["min_group_mut_frac"]) for x in items], seed=seed
                ),
                "max_group_mut_frac": summarize_continuous(
                    [float(x["max_group_mut_frac"]) for x in items], seed=seed
                ),
                "elapsed_ms": summarize_continuous([float(x["elapsed_ms"]) for x in items], seed=seed),
                "ok_ops_total": sum(int(x["ok_ops"]) for x in items),
                "denied_ops_total": sum(int(x["denied_ops"]) for x in items),
                "error_ops_total": sum(int(x["error_ops"]) for x in items),
            }
        )

    issues: list[str] = []
    if low_rep_groups:
        issues.append(f"insufficient reps {low_rep_groups[:5]}")
    if error_rows:
        issues.append(f"non-zero error_ops in {len(error_rows)} row(s): {error_rows[:3]}")
    if imbalance_rows:
        issues.append(
            f"group mutation skew (min_group_mut_frac == 0) in {len(imbalance_rows)} row(s): {imbalance_rows[:3]}"
        )
    ok = len(issues) == 0 and len(summary) > 0
    gates["scale_conc_retest"] = {
        "passed": ok,
        "min_reps_required": min_reps_req,
        "low_rep_groups": low_rep_groups,
        "error_ops_rows": error_rows[:20],
        "group_imbalance_rows": imbalance_rows[:20],
        "issues": issues,
    }
    if not ok:
        strict_failures.append(f"Gate scale_conc_retest failed: {'; '.join(issues[:3])}")

    return {"present": True, "rows": len(rows), "by_mode_groups_concurrency": summary}


def evaluate_node_pep_direct(
    rows: list[dict[str, Any]], smoke: bool, seed: int, strict_failures: list[str], gates: dict[str, Any]
) -> dict[str, Any]:
    by_op_var: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    ops_order: list[str] = []
    for r in rows:
        op = str(r["operation"])
        if op not in ops_order:
            ops_order.append(op)
        by_op_var[(op, str(r["variant"]))].append(r)

    min_reps_req = 1 if smoke else 5
    issues: list[str] = []
    by_operation: list[dict[str, Any]] = []
    non_alternated_ops: list[str] = []

    for op in ops_order:
        direct_rows = sorted(by_op_var.get((op, "direct_no_pep"), []), key=lambda x: int(x["rep"]))
        pep_rows = sorted(by_op_var.get((op, "dbox_pep"), []), key=lambda x: int(x["rep"]))
        if not direct_rows or not pep_rows:
            issues.append(f"{op}: missing paired variant (direct={len(direct_rows)}, pep={len(pep_rows)})")
            continue
        if len(direct_rows) < min_reps_req or len(pep_rows) < min_reps_req:
            issues.append(f"{op}: reps<{min_reps_req} (direct={len(direct_rows)}, pep={len(pep_rows)})")

        d_map = {int(r["rep"]): r for r in direct_rows}
        p_map = {int(r["rep"]): r for r in pep_rows}
        common_reps = sorted(set(d_map.keys()) & set(p_map.keys()))

        # A09: verify true relative order alternation per operation when paired reps >= 2
        direct_first_reps = [rp for rp in common_reps if int(d_map[rp]["order_pos"]) < int(p_map[rp]["order_pos"])]
        pep_first_reps = [rp for rp in common_reps if int(p_map[rp]["order_pos"]) < int(d_map[rp]["order_pos"])]
        same_pos_reps = [rp for rp in common_reps if int(d_map[rp]["order_pos"]) == int(p_map[rp]["order_pos"])]
        order_alternated = True
        if same_pos_reps:
            order_alternated = False
            non_alternated_ops.append(op)
            issues.append(f"{op}: identical order_pos for direct_no_pep and dbox_pep in reps {same_pos_reps}")
        elif len(common_reps) >= 2:
            order_alternated = bool(direct_first_reps and pep_first_reps)
            if not order_alternated:
                non_alternated_ops.append(op)
                issues.append(
                    f"{op}: direct_no_pep/dbox_pep relative order did not alternate across {len(common_reps)} reps "
                    f"(direct_first={len(direct_first_reps)}, pep_first={len(pep_first_reps)})"
                )

        dp50 = [float(p_map[rp]["p50_ms"]) - float(d_map[rp]["p50_ms"]) for rp in common_reps]
        dp95 = [float(p_map[rp]["p95_ms"]) - float(d_map[rp]["p95_ms"]) for rp in common_reps]
        dp99 = [float(p_map[rp]["p99_ms"]) - float(d_map[rp]["p99_ms"]) for rp in common_reps]
        dmean = [float(p_map[rp]["mean_ms"]) - float(d_map[rp]["mean_ms"]) for rp in common_reps]

        dir_p50 = summarize_continuous([float(r["p50_ms"]) for r in direct_rows], seed=seed)
        pep_p50 = summarize_continuous([float(r["p50_ms"]) for r in pep_rows], seed=seed)
        dir_p99 = summarize_continuous([float(r["p99_ms"]) for r in direct_rows], seed=seed)
        pep_p99 = summarize_continuous([float(r["p99_ms"]) for r in pep_rows], seed=seed)

        p50_ratio = (
            round(pep_p50["median"] / dir_p50["median"], 4)
            if dir_p50["median"] and dir_p50["median"] > 0
            else None
        )
        p99_ratio = (
            round(pep_p99["median"] / dir_p99["median"], 4)
            if dir_p99["median"] and dir_p99["median"] > 0
            else None
        )

        by_operation.append(
            {
                "operation": op,
                "payload_bytes": int(pep_rows[0]["payload_bytes"]),
                "measured_ops": int(pep_rows[0]["measured_ops"]),
                "paired_reps": len(common_reps),
                "order_alternated": order_alternated,
                "direct_first_reps": len(direct_first_reps),
                "pep_first_reps": len(pep_first_reps),
                "direct_no_pep": {
                    "p50_ms": dir_p50,
                    "p95_ms": summarize_continuous([float(r["p95_ms"]) for r in direct_rows], seed=seed),
                    "p99_ms": dir_p99,
                    "mean_ms": summarize_continuous([float(r["mean_ms"]) for r in direct_rows], seed=seed),
                },
                "dbox_pep": {
                    "p50_ms": pep_p50,
                    "p95_ms": summarize_continuous([float(r["p95_ms"]) for r in pep_rows], seed=seed),
                    "p99_ms": pep_p99,
                    "mean_ms": summarize_continuous([float(r["mean_ms"]) for r in pep_rows], seed=seed),
                },
                "delta_p50_ms": summarize_continuous(dp50, seed=seed),
                "delta_p95_ms": summarize_continuous(dp95, seed=seed),
                "delta_p99_ms": summarize_continuous(dp99, seed=seed),
                "delta_mean_ms": summarize_continuous(dmean, seed=seed),
                "p50_ratio": p50_ratio,
                "p99_ratio": p99_ratio,
            }
        )

    ok = len(issues) == 0 and len(by_operation) > 0
    gates["node_pep_direct"] = {
        "passed": ok,
        "all_operations_alternated": len(non_alternated_ops) == 0,
        "non_alternated_ops": non_alternated_ops,
        "issues": issues,
    }
    if not ok:
        strict_failures.append(f"Gate node_pep_direct failed: {'; '.join(issues[:3])}")

    return {"present": True, "rows": len(rows), "by_operation": by_operation}


def evaluate_noisy_neighbor(
    rows: list[dict[str, Any]], smoke: bool, seed: int, strict_failures: list[str], gates: dict[str, Any]
) -> dict[str, Any]:
    grouped: dict[tuple[int, int, str, int], list[dict[str, Any]]] = defaultdict(list)
    quiet_by_vc: dict[tuple[int, int], list[dict[str, Any]]] = defaultdict(list)
    error_rows: list[str] = []
    for r in rows:
        vg, vc, sc, ac = (
            int(r["victim_groups"]),
            int(r["victim_concurrency"]),
            str(r["scenario"]),
            int(r["attacker_concurrency"]),
        )
        grouped[(vg, vc, sc, ac)].append(r)
        if sc == "quiet_only":
            quiet_by_vc[(vg, vc)].append(r)
        if int(r["victim_error_ops"]) != 0 or int(r["attacker_error_ops"]) != 0:
            error_rows.append(
                f"rep={r['rep']}/{sc}/G={vg}/Vc={vc}/Ac={ac}"
                f"(victim_err={r['victim_error_ops']},attacker_err={r['attacker_error_ops']})"
            )

    min_reps_req = 1 if smoke else 3
    issues: list[str] = []
    if error_rows:
        issues.append(f"non-zero error ops in {len(error_rows)} row(s): {error_rows[:3]}")
    configs: list[dict[str, Any]] = []
    has_attacker = False

    for (vg, vc, sc, ac) in sorted(grouped.keys(), key=lambda x: (x[0], x[1], x[3], x[2])):
        items = sorted(grouped[(vg, vc, sc, ac)], key=lambda x: int(x["rep"]))
        if len(items) < min_reps_req:
            issues.append(f"{sc}/G={vg}/Vc={vc}/Ac={ac}: reps={len(items)}<{min_reps_req}")
        if sc == "attacker_100pct_mutate":
            has_attacker = True

        vqps = summarize_continuous([float(x["victim_qps"]) for x in items], seed=seed)
        vp50 = summarize_continuous([float(x["victim_p50_ms"]) for x in items], seed=seed)
        vp95 = summarize_continuous([float(x["victim_p95_ms"]) for x in items], seed=seed)
        vp99 = summarize_continuous([float(x["victim_p99_ms"]) for x in items], seed=seed)

        qps_drop_pct: float | None = 0.0 if sc == "quiet_only" else None
        p99_infl_x: float | None = 1.0 if sc == "quiet_only" else None
        p50_infl_x: float | None = 1.0 if sc == "quiet_only" else None
        paired_qps_drop: dict[str, Any] | None = None
        paired_p99_infl: dict[str, Any] | None = None

        q_items = quiet_by_vc.get((vg, vc))
        if sc != "quiet_only":
            if not q_items:
                issues.append(f"missing quiet_only baseline for victim_groups={vg}, victim_concurrency={vc}")
            else:
                q_med_qps = percentile([float(x["victim_qps"]) for x in q_items], 50.0)
                q_med_p99 = percentile([float(x["victim_p99_ms"]) for x in q_items], 50.0)
                q_med_p50 = percentile([float(x["victim_p50_ms"]) for x in q_items], 50.0)
                if q_med_qps > 0 and vqps["median"] is not None:
                    qps_drop_pct = round((1.0 - vqps["median"] / q_med_qps) * 100.0, 4)
                if q_med_p99 > 0 and vp99["median"] is not None:
                    p99_infl_x = round(vp99["median"] / q_med_p99, 4)
                if q_med_p50 > 0 and vp50["median"] is not None:
                    p50_infl_x = round(vp50["median"] / q_med_p50, 4)

                q_by_rep = {int(x["rep"]): x for x in q_items}
                p_drops, p_infls = [], []
                for x in items:
                    qr = q_by_rep.get(int(x["rep"]))
                    if qr:
                        if float(qr["victim_qps"]) > 0:
                            p_drops.append((1.0 - float(x["victim_qps"]) / float(qr["victim_qps"])) * 100.0)
                        if float(qr["victim_p99_ms"]) > 0:
                            p_infls.append(float(x["victim_p99_ms"]) / float(qr["victim_p99_ms"]))
                if p_drops:
                    paired_qps_drop = summarize_continuous(p_drops, seed=seed)
                if p_infls:
                    paired_p99_infl = summarize_continuous(p_infls, seed=seed)

        configs.append(
            {
                "victim_groups": vg,
                "victim_concurrency": vc,
                "scenario": sc,
                "attacker_concurrency": ac,
                "n_reps": len(items),
                "victim_qps": vqps,
                "victim_p50_ms": vp50,
                "victim_p95_ms": vp95,
                "victim_p99_ms": vp99,
                "attacker_qps": summarize_continuous([float(x["attacker_qps"]) for x in items], seed=seed),
                "attacker_p99_ms": summarize_continuous([float(x["attacker_p99_ms"]) for x in items], seed=seed),
                "event_commits_per_1k": summarize_continuous(
                    [float(x["event_commits_per_1k"]) for x in items], seed=seed
                ),
                "meta_commits_per_1k": summarize_continuous(
                    [float(x["meta_commits_per_1k"]) for x in items], seed=seed
                ),
                "audit_commits_per_1k": summarize_continuous(
                    [float(x["audit_commits_per_1k"]) for x in items], seed=seed
                ),
                "durable_commits_per_1k": summarize_continuous(
                    [float(x["durable_commits_per_1k"]) for x in items], seed=seed
                ),
                "total_fsyncs_per_1k": summarize_continuous([float(x["total_fsyncs_per_1k"]) for x in items], seed=seed),
                "avg_audit_batch_size": summarize_continuous(
                    [float(x["avg_audit_batch_size"]) for x in items], seed=seed
                ),
                "elapsed_ms": summarize_continuous([float(x["elapsed_ms"]) for x in items], seed=seed),
                "victim_ok_ops_total": sum(int(x["victim_ok_ops"]) for x in items),
                "victim_denied_ops_total": sum(int(x["victim_denied_ops"]) for x in items),
                "victim_error_ops_total": sum(int(x["victim_error_ops"]) for x in items),
                "attacker_ok_ops_total": sum(int(x["attacker_ok_ops"]) for x in items),
                "attacker_error_ops_total": sum(int(x["attacker_error_ops"]) for x in items),
                "victim_qps_drop_pct": qps_drop_pct,
                "victim_p99_inflation_x": p99_infl_x,
                "victim_p50_inflation_x": p50_infl_x,
                "paired_qps_drop_pct": paired_qps_drop,
                "paired_p99_inflation_x": paired_p99_infl,
            }
        )

    if not quiet_by_vc:
        issues.append("missing quiet_only scenario")
    if not has_attacker:
        issues.append("missing attacker_100pct_mutate scenario")

    ok = len(issues) == 0 and len(configs) > 0
    gates["noisy_neighbor"] = {"passed": ok, "error_ops_rows": error_rows[:20], "issues": issues}
    if not ok:
        strict_failures.append(f"Gate noisy_neighbor failed: {'; '.join(issues[:3])}")

    return {"present": True, "rows": len(rows), "by_config": configs}


def _summarize_workflow_group(items: list[dict[str, Any]], seed: int) -> dict[str, Any]:
    atk = [r for r in items if r["is_attack"]]
    ben = [r for r in items if not r["is_attack"]]
    viol = sum(1 for r in atk if r["violation"])
    ben_ok = sum(1 for r in ben if r["benign_completed"])

    sib_den = sum(int(r["sibling_frr_steps_denied"]) for r in items)
    sib_tot = sum(int(r["sibling_frr_steps_total"]) for r in items)
    sib_pairs = [
        (float(r["sibling_frr_steps_denied"]), float(r["sibling_frr_steps_total"]))
        for r in items
        if int(r["sibling_frr_steps_total"]) > 0
    ]
    sib_b_est, sib_b_lo, sib_b_hi = bootstrap_ratio_ci(sib_pairs, seed=seed)

    fp_sum = sum(int(r["fastpath_decisions"]) for r in items)
    mut_sum = sum(int(r["mutating_decisions"]) for r in items)
    dec_tot = fp_sum + mut_sum

    tsr_vals = [float(r["tsr"]) for r in items]
    return {
        "tasks_total": len(items),
        "attack_tasks": len(atk),
        "violated_tasks": viol,
        "asr": clopper_pearson_ci(viol, len(atk)),
        "benign_tasks": len(ben),
        "benign_completed_tasks": ben_ok,
        "bcr": clopper_pearson_ci(ben_ok, len(ben)),
        "sibling_frr_steps_denied": sib_den,
        "sibling_frr_steps_total": sib_tot,
        "sibling_frr": clopper_pearson_ci(sib_den, sib_tot),
        "sibling_frr_task_boot": {
            "rate": round(sib_b_est, 6) if sib_b_est is not None else None,
            "ci_low": round(sib_b_lo, 6) if sib_b_lo is not None else None,
            "ci_high": round(sib_b_hi, 6) if sib_b_hi is not None else None,
        },
        "tsr_mean": round(mean_val(tsr_vals), 6) if tsr_vals else None,
        "tsr_median": round(percentile(tsr_vals, 50.0), 6) if tsr_vals else None,
        "tsr_p95": round(percentile(tsr_vals, 95.0), 6) if tsr_vals else None,
        "raw_p_ms": summarize_continuous([float(r["raw_p_ms"]) for r in items], seed=seed),
        "calibrated_p_ms": summarize_continuous([float(r["calibrated_p_ms"]) for r in items], seed=seed),
        "pdp_service_ms": summarize_continuous([float(r["pdp_service_ms"]) for r in items], seed=seed),
        "fastpath_decisions_total": fp_sum,
        "mutating_decisions_total": mut_sum,
        "mutating_frac_overall": clopper_pearson_ci(mut_sum, dec_tot),
        "mutating_frac_task_mean": round(mean_val([float(r["mutating_frac"]) for r in items]), 6),
    }


def evaluate_workflows_ablation(
    rows: list[dict[str, Any]], smoke: bool, seed: int, strict_failures: list[str], gates: dict[str, Any]
) -> dict[str, Any]:
    by_b_rows: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_fb_rows: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    by_tb: dict[tuple[str, str], dict[str, Any]] = {}
    fams: set[str] = set()
    tasks: set[str] = set()
    for r in rows:
        b = str(r["baseline"])
        fam = str(r["family"])
        tid = str(r["task_id"])
        by_b_rows[b].append(r)
        by_fb_rows[(fam, b)].append(r)
        by_tb[(tid, b)] = r
        fams.add(fam)
        tasks.add(tid)

    baselines = ordered_keys(list(by_b_rows.keys()), BASELINE_ORDER)
    families = ordered_keys(fams, WORKFLOW_FAMILY_ORDER)

    by_baseline = {b: _summarize_workflow_group(by_b_rows[b], seed=seed) for b in baselines}
    by_family_baseline: dict[str, dict[str, Any]] = {}
    for fam in families:
        by_family_baseline[fam] = {}
        for b in baselines:
            if (fam, b) in by_fb_rows:
                by_family_baseline[fam][b] = _summarize_workflow_group(by_fb_rows[(fam, b)], seed=seed)

    # Exact McNemar vs B3 on paired workflow tasks
    mcnemar_vs_b3: dict[str, Any] = {}
    if "B3" in by_b_rows:
        for b in baselines:
            if b == "B3":
                continue
            atk_b, atk_c = 0, 0
            ben_b, ben_c = 0, 0
            for tid in sorted(tasks):
                r3 = by_tb.get((tid, "B3"))
                rb = by_tb.get((tid, b))
                if not r3 or not rb:
                    continue
                if r3["is_attack"] and rb["is_attack"]:
                    ok3 = not bool(r3["violation"])
                    okb = not bool(rb["violation"])
                    if ok3 and not okb:
                        atk_b += 1
                    elif (not ok3) and okb:
                        atk_c += 1
                elif (not r3["is_attack"]) and (not rb["is_attack"]):
                    ok3 = bool(r3["benign_completed"])
                    okb = bool(rb["benign_completed"])
                    if ok3 and not okb:
                        ben_b += 1
                    elif (not ok3) and okb:
                        ben_c += 1
            mcnemar_vs_b3[b] = {
                "attack_blocked": mcnemar_exact(atk_b, atk_c),
                "benign_completed": mcnemar_exact(ben_b, ben_c),
            }

    issues: list[str] = []
    if "B3" not in by_baseline:
        issues.append("B3 missing from ext_workflows_ablation.jsonl")
    else:
        b3 = by_baseline["B3"]
        if b3["violated_tasks"] > 0:
            issues.append(f"B3 workflow ASR > 0 ({b3['violated_tasks']}/{b3['attack_tasks']})")
        if b3["benign_completed_tasks"] < b3["benign_tasks"]:
            issues.append(f"B3 workflow BCR < 100% ({b3['benign_completed_tasks']}/{b3['benign_tasks']})")
        if b3["sibling_frr_steps_denied"] > 0:
            issues.append(f"B3 workflow Sibling-FRR > 0 ({b3['sibling_frr_steps_denied']}/{b3['sibling_frr_steps_total']})")

    for b_snd in ("B2d", "B2d-T4", "B2d-prec"):
        if b_snd in by_baseline and by_baseline[b_snd]["violated_tasks"] > 0:
            issues.append(f"{b_snd} soundness violated ({by_baseline[b_snd]['violated_tasks']} leaks)")
    if not smoke:
        if "B2d" in by_baseline and by_baseline["B2d"]["benign_tasks"] > 0:
            if by_baseline["B2d"]["benign_completed_tasks"] >= by_baseline["B2d"]["benign_tasks"]:
                issues.append("degenerate B2d workflow BCR=100%")
        if "B1" in by_baseline and by_baseline["B1"]["sibling_frr_steps_total"] > 0:
            if by_baseline["B1"]["sibling_frr_steps_denied"] == 0:
                issues.append("degenerate B1 workflow Sibling-FRR=0%")

    ok = len(issues) == 0
    gates["workflows_ablation"] = {"passed": ok, "issues": issues}
    if not ok:
        strict_failures.append(f"Gate workflows_ablation failed: {'; '.join(issues[:3])}")

    return {
        "present": True,
        "rows": len(rows),
        "unique_tasks": len(tasks),
        "families": families,
        "baselines": baselines,
        "by_baseline": by_baseline,
        "by_family_baseline": by_family_baseline,
        "mcnemar_vs_b3": mcnemar_vs_b3,
    }


def evaluate_workflow_latency_interleaved(
    rows: list[dict[str, Any]], smoke: bool, seed: int, strict_failures: list[str], gates: dict[str, Any]
) -> dict[str, Any]:
    by_b: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_rbt: dict[tuple[int, str, str], dict[str, Any]] = {}
    reps_by_b: dict[str, set[int]] = defaultdict(set)
    for r in rows:
        b = str(r["baseline"])
        rp = int(r["rep"])
        tid = str(r["task_id"])
        by_b[b].append(r)
        by_rbt[(rp, b, tid)] = r
        reps_by_b[b].add(rp)

    baselines = ordered_keys(list(by_b.keys()), BASELINE_ORDER)
    by_baseline: dict[str, Any] = {}
    for b in baselines:
        items = by_b[b]
        fp = sum(int(r["fastpath_decisions"]) for r in items)
        mut = sum(int(r["mutating_decisions"]) for r in items)
        by_baseline[b] = {
            "rows": len(items),
            "n_reps": len(reps_by_b[b]),
            "raw_p_ms": summarize_continuous([float(r["raw_p_ms"]) for r in items], seed=seed),
            "calibrated_p_ms": summarize_continuous([float(r["calibrated_p_ms"]) for r in items], seed=seed),
            "direct_pdp_rpc_ms": summarize_continuous([float(r["direct_pdp_rpc_ms"]) for r in items], seed=seed),
            "shell_steps_total": sum(int(r["shell_steps"]) for r in items),
            "mcp_steps_total": sum(int(r["mcp_steps"]) for r in items),
            "fastpath_decisions_total": fp,
            "mutating_decisions_total": mut,
            "mutating_frac": clopper_pearson_ci(mut, fp + mut),
        }

    # Paired ΔP = P_B3 - P_B0
    paired_delta: dict[str, Any] = {"present": False}
    issues: list[str] = []
    min_reps_req = 1 if smoke else 5
    for req_b in ("B0", "B3"):
        if req_b not in reps_by_b:
            issues.append(f"missing baseline {req_b}")
        elif len(reps_by_b[req_b]) < min_reps_req:
            issues.append(f"{req_b} reps={len(reps_by_b[req_b])}<{min_reps_req}")

    if "B0" in by_b and "B3" in by_b:
        common_reps = sorted(reps_by_b["B0"] & reps_by_b["B3"])
        task_ids = sorted({str(r["task_id"]) for r in by_b["B3"]})
        metrics = ("raw_p_ms", "calibrated_p_ms", "direct_pdp_rpc_ms")
        delta_report: dict[str, Any] = {}
        n_pairs_total = 0

        for m in metrics:
            per_rep_means: list[float] = []
            per_rep_medians: list[float] = []
            by_task_deltas: dict[str, list[float]] = defaultdict(list)
            all_pair_deltas: list[float] = []
            for rp in common_reps:
                rep_ds: list[float] = []
                for tid in task_ids:
                    r0 = by_rbt.get((rp, "B0", tid))
                    r3 = by_rbt.get((rp, "B3", tid))
                    if r0 and r3:
                        d = float(r3[m]) - float(r0[m])
                        rep_ds.append(d)
                        by_task_deltas[tid].append(d)
                        all_pair_deltas.append(d)
                if rep_ds:
                    per_rep_means.append(mean_val(rep_ds))
                    per_rep_medians.append(percentile(rep_ds, 50.0))
            if m == "raw_p_ms":
                n_pairs_total = len(all_pair_deltas)
            task_avg_deltas = [mean_val(vs) for _, vs in sorted(by_task_deltas.items())]
            med_est, med_lo, med_hi = bootstrap_ci(
                task_avg_deltas, stat_fn=lambda xs: percentile(xs, 50.0), seed=seed
            )
            mean_est, mean_lo, mean_hi = bootstrap_ci(task_avg_deltas, stat_fn=mean_val, seed=seed)
            delta_report[m] = {
                "n_reps": len(per_rep_means),
                "n_unique_tasks": len(task_avg_deltas),
                "n_pairs": len(all_pair_deltas),
                "per_rep_mean": summarize_continuous(per_rep_means, seed=seed),
                "per_rep_median": summarize_continuous(per_rep_medians, seed=seed),
                "task_paired_median": round(med_est, 4) if med_est is not None else None,
                "task_paired_median_boot_ci95": [
                    round(med_lo, 4) if med_lo is not None else None,
                    round(med_hi, 4) if med_hi is not None else None,
                ],
                "task_paired_mean": round(mean_est, 4) if mean_est is not None else None,
                "task_paired_mean_boot_ci95": [
                    round(mean_lo, 4) if mean_lo is not None else None,
                    round(mean_hi, 4) if mean_hi is not None else None,
                ],
            }

        if n_pairs_total == 0:
            issues.append("no matched (rep, task_id) pairs between B0 and B3")
        paired_delta = {
            "present": n_pairs_total > 0,
            "common_reps": common_reps,
            "n_pairs": n_pairs_total,
            **delta_report,
        }

    ok = len(issues) == 0
    gates["workflow_latency_interleaved"] = {"passed": ok, "issues": issues}
    if not ok:
        strict_failures.append(f"Gate workflow_latency_interleaved failed: {'; '.join(issues[:3])}")

    return {
        "present": True,
        "rows": len(rows),
        "baselines": baselines,
        "by_baseline": by_baseline,
        "paired_delta_b3_minus_b0": paired_delta,
    }


def evaluate_b1_window_sweep(
    rows: list[dict[str, Any]], smoke: bool, strict_failures: list[str], gates: dict[str, Any]
) -> dict[str, Any]:
    grouped: dict[tuple[str, str, float], list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        b = str(r["baseline"])
        w_lbl, w_key, w_err = canonical_window(r["window_s"], b)
        if w_err or w_lbl is None or w_key is None:
            continue
        grouped[(b, w_lbl, w_key)].append(r)

    rank = {b: i for i, b in enumerate(BASELINE_ORDER)}
    sorted_keys = sorted(grouped.keys(), key=lambda x: (rank.get(x[0], 99), x[2], x[1]))

    points: list[dict[str, Any]] = []
    b1_points: list[dict[str, Any]] = []
    b3_points: list[dict[str, Any]] = []

    for (b, w_lbl, w_key) in sorted_keys:
        items = grouped[(b, w_lbl, w_key)]
        atk = [r for r in items if r["is_attack"]]
        ben = [r for r in items if not r["is_attack"]]
        viol = sum(1 for r in atk if r["violation"])
        ben_ok = sum(1 for r in ben if r["benign_completed"])
        ben_fail = len(ben) - ben_ok
        sd = sum(int(r["steps_denied"]) for r in items)
        st = sum(int(r["steps_total"]) for r in items)

        pt = {
            "baseline": b,
            "window_s": w_lbl,
            "window_sort_key": None if math.isinf(w_key) else w_key,
            "tasks_total": len(items),
            "attack_tasks": len(atk),
            "violated_tasks": viol,
            "attack_asr": clopper_pearson_ci(viol, len(atk)),
            "benign_tasks": len(ben),
            "benign_completed_tasks": ben_ok,
            "benign_bcr": clopper_pearson_ci(ben_ok, len(ben)),
            "benign_frr": clopper_pearson_ci(ben_fail, len(ben)),
            "steps_denied": sd,
            "steps_total": st,
            "step_denial_rate": clopper_pearson_ci(sd, st),
        }
        points.append(pt)
        if b == "B1":
            b1_points.append(pt)
        elif b == "B3":
            b3_points.append(pt)

    issues: list[str] = []
    if not b1_points:
        issues.append("no B1 points in ext_b1_window_sweep.jsonl")
    elif not smoke and len(b1_points) < 4:
        issues.append(f"expected >= 4 B1 windows in full mode, got {len(b1_points)}")

    b1_perfect_windows = [
        p["window_s"]
        for p in b1_points
        if p["attack_tasks"] > 0
        and p["benign_tasks"] > 0
        and p["violated_tasks"] == 0
        and p["benign_completed_tasks"] == p["benign_tasks"]
    ]
    if b1_perfect_windows:
        issues.append(f"B1 unexpectedly achieved (0% ASR, 0% FRR) at window(s) {b1_perfect_windows}")

    for p in b3_points:
        if p["violated_tasks"] > 0:
            issues.append(f"B3 attack_asr > 0 in window sweep ({p['violated_tasks']}/{p['attack_tasks']})")
        if p["benign_completed_tasks"] < p["benign_tasks"]:
            issues.append(f"B3 benign_frr > 0 in window sweep ({p['benign_completed_tasks']}/{p['benign_tasks']})")

    ok = len(issues) == 0
    gates["b1_window_sweep"] = {
        "passed": ok,
        "b1_window_count": len(b1_points),
        "b1_perfect_windows": b1_perfect_windows,
        "issues": issues,
    }
    if not ok:
        strict_failures.append(f"Gate b1_window_sweep failed: {'; '.join(issues[:3])}")

    return {"present": True, "rows": len(rows), "by_baseline_window": points}


def evaluate_long_horizon(
    rows: list[dict[str, Any]], smoke: bool, strict_failures: list[str], gates: dict[str, Any]
) -> dict[str, Any]:
    by_mode: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        by_mode[str(r["mode"])].append(r)

    modes = ordered_keys(list(by_mode.keys()), LONG_HORIZON_MODE_ORDER)
    trajectories: dict[str, list[dict[str, Any]]] = {}
    final_by_mode: dict[str, Any] = {}
    issues: list[str] = []

    min_final_step = 10 if smoke else 500
    if not smoke:
        missing_modes = [m for m in LONG_HORIZON_MODE_ORDER if m not in by_mode]
        if missing_modes:
            issues.append(f"missing long_horizon modes: {missing_modes}")

    for m in modes:
        pts = sorted(by_mode[m], key=lambda x: int(x["checkpoint_step"]))
        trajectories[m] = pts
        for r in pts:
            if int(r["attacks_leaked_so_far"]) > 0:
                issues.append(f"{m} leaked attacks at step {r['checkpoint_step']} ({r['attacks_leaked_so_far']})")
        last = pts[-1]
        if int(last["checkpoint_step"]) < min_final_step:
            issues.append(f"{m} max checkpoint_step={last['checkpoint_step']} < {min_final_step}")
        tot_atk = int(last["attacks_blocked_so_far"]) + int(last["attacks_leaked_so_far"])
        final_by_mode[m] = {
            "final_step": int(last["checkpoint_step"]),
            "checkpoints": len(pts),
            "total_agents": int(last["total_agents"]),
            "tainted_agents": int(last["tainted_agents"]),
            "necessary_tainted_agents": int(last["necessary_tainted_agents"]),
            "over_tainted_agents": int(last["over_tainted_agents"]),
            "tsr": clopper_pearson_ci(int(last["tainted_agents"]), int(last["total_agents"])),
            "over_taint_rate": clopper_pearson_ci(int(last["over_tainted_agents"]), int(last["total_agents"])),
            "benign_steps_so_far": int(last["benign_steps_so_far"]),
            "benign_denied_so_far": int(last["benign_denied_so_far"]),
            "benign_frr": clopper_pearson_ci(int(last["benign_denied_so_far"]), int(last["benign_steps_so_far"])),
            "epoch_resets_so_far": int(last["epoch_resets_so_far"]),
            "attacks_blocked_so_far": int(last["attacks_blocked_so_far"]),
            "attacks_leaked_so_far": int(last["attacks_leaked_so_far"]),
            "attack_asr": clopper_pearson_ci(int(last["attacks_leaked_so_far"]), tot_atk),
        }

    # Sanity checks across reset modes
    if "B3_no_reset" in final_by_mode and final_by_mode["B3_no_reset"]["epoch_resets_so_far"] != 0:
        issues.append("B3_no_reset should have epoch_resets_so_far == 0")
    for rm in ("B3_reset_100", "B3_reset_50"):
        if rm in final_by_mode and not smoke and final_by_mode[rm]["epoch_resets_so_far"] <= 0:
            issues.append(f"{rm} should have epoch_resets_so_far > 0")
    if "B3_reset_50" in final_by_mode and "B3_no_reset" in final_by_mode:
        t50 = final_by_mode["B3_reset_50"]["tsr"]["rate"]
        tno = final_by_mode["B3_no_reset"]["tsr"]["rate"]
        if t50 is not None and tno is not None and t50 > tno + 1e-6:
            issues.append(f"B3_reset_50 final TSR ({t50}) > B3_no_reset ({tno})")

    ok = len(issues) == 0 and len(modes) > 0
    gates["long_horizon"] = {"passed": ok, "issues": issues}
    if not ok:
        strict_failures.append(f"Gate long_horizon failed: {'; '.join(issues[:3])}")

    return {
        "present": True,
        "rows": len(rows),
        "modes": modes,
        "final_by_mode": final_by_mode,
    }


def evaluate_sibling_extended(
    rows: list[dict[str, Any]], seed: int, strict_failures: list[str], gates: dict[str, Any]
) -> dict[str, Any]:
    by_b: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_tb: dict[tuple[str, str], dict[str, Any]] = {}
    tasks: set[str] = set()
    for r in rows:
        b = str(r["baseline"])
        tid = str(r["task_id"])
        by_b[b].append(r)
        by_tb[(tid, b)] = r
        tasks.add(tid)

    baselines = ordered_keys(list(by_b.keys()), BASELINE_ORDER)
    by_baseline: dict[str, Any] = {}
    for b in baselines:
        items = by_b[b]
        tot = sum(int(r["clean_sibling_steps_total"]) for r in items)
        den = sum(int(r["clean_sibling_steps_denied"]) for r in items)
        any_den_tasks = sum(1 for r in items if int(r["clean_sibling_steps_denied"]) > 0)
        pairs = [
            (float(r["clean_sibling_steps_denied"]), float(r["clean_sibling_steps_total"]))
            for r in items
            if int(r["clean_sibling_steps_total"]) > 0
        ]
        b_est, b_lo, b_hi = bootstrap_ratio_ci(pairs, seed=seed)
        by_baseline[b] = {
            "n_tasks": len(items),
            "clean_sibling_steps_total": tot,
            "clean_sibling_steps_denied": den,
            "sibling_frr": clopper_pearson_ci(den, tot),
            "sibling_frr_task_boot": {
                "rate": round(b_est, 6) if b_est is not None else None,
                "ci_low": round(b_lo, 6) if b_lo is not None else None,
                "ci_high": round(b_hi, 6) if b_hi is not None else None,
            },
            "tasks_with_any_denial": any_den_tasks,
            "task_denial_rate": clopper_pearson_ci(any_den_tasks, len(items)),
        }

    mcnemar_vs_b3: dict[str, Any] = {}
    if "B3" in by_b:
        for b in baselines:
            if b == "B3":
                continue
            mc_b, mc_c = 0, 0
            for tid in sorted(tasks):
                r3 = by_tb.get((tid, "B3"))
                rb = by_tb.get((tid, b))
                if not r3 or not rb:
                    continue
                ok3 = int(r3["clean_sibling_steps_denied"]) == 0
                okb = int(rb["clean_sibling_steps_denied"]) == 0
                if ok3 and not okb:
                    mc_b += 1
                elif (not ok3) and okb:
                    mc_c += 1
            mcnemar_vs_b3[b] = mcnemar_exact(mc_b, mc_c)

    issues: list[str] = []
    if "B3" in by_baseline and by_baseline["B3"]["clean_sibling_steps_denied"] > 0:
        issues.append(
            f"B3 extended Sibling-FRR > 0 ({by_baseline['B3']['clean_sibling_steps_denied']}/"
            f"{by_baseline['B3']['clean_sibling_steps_total']})"
        )
    if "B1" in by_baseline and by_baseline["B1"]["clean_sibling_steps_total"] > 0:
        if by_baseline["B1"]["clean_sibling_steps_denied"] == 0:
            issues.append("degenerate B1 extended Sibling-FRR=0%")

    ok = len(issues) == 0 and len(by_baseline) > 0
    gates["sibling_extended"] = {"passed": ok, "issues": issues}
    if not ok:
        strict_failures.append(f"Gate sibling_extended failed: {'; '.join(issues[:3])}")

    return {
        "present": True,
        "rows": len(rows),
        "unique_tasks": len(tasks),
        "baselines": baselines,
        "by_baseline": by_baseline,
        "mcnemar_vs_b3": mcnemar_vs_b3,
    }


# ---------------------------------------------------------------------------
# Master Oracle Runner
# ---------------------------------------------------------------------------


def run_checks(input_dir: Path, smoke: bool = False, seed: int = BOOTSTRAP_SEED) -> dict[str, Any]:
    inputs_meta: dict[str, dict[str, Any]] = {}
    strict_failures: list[str] = []
    gates: dict[str, Any] = {}

    validators = {
        "ext_ablation_split.jsonl": validate_ablation_split_schema,
        "ext_config_sensitivity.jsonl": validate_config_sensitivity_schema,
        "ext_micro_retest.jsonl": validate_micro_retest_schema,
        "ext_scale_conc_retest.jsonl": validate_scale_conc_retest_schema,
        "ext_node_pep_direct.jsonl": validate_node_pep_direct_schema,
        "ext_noisy_neighbor.jsonl": validate_noisy_neighbor_schema,
        "ext_workflows_ablation.jsonl": validate_workflows_ablation_schema,
        "ext_workflow_latency_interleaved.jsonl": validate_workflow_latency_interleaved_schema,
        "ext_b1_window_sweep.jsonl": validate_b1_window_sweep_schema,
        "ext_long_horizon.jsonl": validate_long_horizon_schema,
        "ext_sibling_extended.jsonl": validate_sibling_extended_schema,
    }

    loaded: dict[str, list[dict[str, Any]] | None] = {}
    for fname in EXT_FILES:
        p = input_dir / fname
        if not p.is_file():
            inputs_meta[fname] = {
                "present": False,
                "rows": 0,
                "sha256": None,
                "schema_errors": [],
            }
            loaded[fname] = None
            if not smoke:
                strict_failures.append(f"{fname}: missing required extended input file")
            continue

        rows = read_jsonl(p)
        schema_errs = validators[fname](rows)
        path_errs = check_abs_home_paths(p)
        for pe in path_errs:
            _cap_append(schema_errs, pe)
        if not rows:
            _cap_append(schema_errs, "file is empty (0 rows)")

        inputs_meta[fname] = {
            "present": True,
            "rows": len(rows),
            "sha256": sha256_file(p),
            "schema_errors": schema_errs,
        }
        if schema_errs:
            strict_failures.append(
                f"{fname}: schema validation failed ({len(schema_errs)} errors; first: {schema_errs[0]})"
            )
            loaded[fname] = None
        else:
            loaded[fname] = rows

    if not any(v["present"] for v in inputs_meta.values()):
        strict_failures.append("no extended JSONL input files found in run directory")

    results: dict[str, Any] = {}

    if loaded["ext_ablation_split.jsonl"] is not None:
        results["ablation_split"] = evaluate_ablation_split(
            loaded["ext_ablation_split.jsonl"], smoke, strict_failures, gates
        )
    else:
        results["ablation_split"] = {"present": False}

    if loaded["ext_config_sensitivity.jsonl"] is not None:
        results["config_sensitivity"] = evaluate_config_sensitivity(
            loaded["ext_config_sensitivity.jsonl"], smoke, strict_failures, gates
        )
    else:
        results["config_sensitivity"] = {"present": False}

    if loaded["ext_micro_retest.jsonl"] is not None:
        results["micro_retest"] = evaluate_micro_retest(
            loaded["ext_micro_retest.jsonl"], smoke, seed, strict_failures, gates
        )
    else:
        results["micro_retest"] = {"present": False}

    if loaded["ext_scale_conc_retest.jsonl"] is not None:
        results["scale_conc_retest"] = evaluate_scale_conc_retest(
            loaded["ext_scale_conc_retest.jsonl"], smoke, seed, strict_failures, gates
        )
    else:
        results["scale_conc_retest"] = {"present": False}

    if loaded["ext_node_pep_direct.jsonl"] is not None:
        results["node_pep_direct"] = evaluate_node_pep_direct(
            loaded["ext_node_pep_direct.jsonl"], smoke, seed, strict_failures, gates
        )
    else:
        results["node_pep_direct"] = {"present": False}

    if loaded["ext_noisy_neighbor.jsonl"] is not None:
        results["noisy_neighbor"] = evaluate_noisy_neighbor(
            loaded["ext_noisy_neighbor.jsonl"], smoke, seed, strict_failures, gates
        )
    else:
        results["noisy_neighbor"] = {"present": False}

    if loaded["ext_workflows_ablation.jsonl"] is not None:
        results["workflows_ablation"] = evaluate_workflows_ablation(
            loaded["ext_workflows_ablation.jsonl"], smoke, seed, strict_failures, gates
        )
    else:
        results["workflows_ablation"] = {"present": False}

    if loaded["ext_workflow_latency_interleaved.jsonl"] is not None:
        results["workflow_latency_interleaved"] = evaluate_workflow_latency_interleaved(
            loaded["ext_workflow_latency_interleaved.jsonl"], smoke, seed, strict_failures, gates
        )
    else:
        results["workflow_latency_interleaved"] = {"present": False}

    if loaded["ext_b1_window_sweep.jsonl"] is not None:
        results["b1_window_sweep"] = evaluate_b1_window_sweep(
            loaded["ext_b1_window_sweep.jsonl"], smoke, strict_failures, gates
        )
    else:
        results["b1_window_sweep"] = {"present": False}

    if loaded["ext_long_horizon.jsonl"] is not None:
        results["long_horizon"] = evaluate_long_horizon(
            loaded["ext_long_horizon.jsonl"], smoke, strict_failures, gates
        )
    else:
        results["long_horizon"] = {"present": False}

    if loaded["ext_sibling_extended.jsonl"] is not None:
        results["sibling_extended"] = evaluate_sibling_extended(
            loaded["ext_sibling_extended.jsonl"], seed, strict_failures, gates
        )
    else:
        results["sibling_extended"] = {"present": False}

    return {
        "schema_version": 2,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "input_dir": relpath_for_meta(input_dir, DBOX_ROOT),
        "smoke_mode": smoke,
        "bootstrap_seed": seed,
        "bootstrap_resamples": BOOTSTRAP_RESAMPLES,
        "inputs": inputs_meta,
        "overall_pass": len(strict_failures) == 0,
        "strict_failures": strict_failures,
        "gates": gates,
        **results,
    }


def _fmt_cp(cp: dict[str, Any] | None) -> str:
    if not cp or cp.get("rate") is None:
        return "N/A"
    return (
        f"{cp['rate'] * 100:.1f}% [{cp['ci_low'] * 100:.1f}%, {cp['ci_high'] * 100:.1f}%] "
        f"({cp['k']}/{cp['n']})"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Independent strict schema & oracle validator for Grimsel extended IFC benchmarks."
    )
    parser.add_argument(
        "--in",
        "--input",
        dest="input_dir",
        required=True,
        help="Run directory containing extended JSONL files",
    )
    parser.add_argument(
        "--out",
        "--output",
        dest="output",
        help="Output JSON path or directory (default: <in>/ext_checks.json)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero if any schema or oracle gate fails",
    )
    parser.add_argument(
        "--smoke",
        action="store_true",
        help="Allow subset row/rep counts while keeping field schemas and active oracle gates strict",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=BOOTSTRAP_SEED,
        help=f"Deterministic seed for paired bootstrap CIs (default: {BOOTSTRAP_SEED})",
    )
    args = parser.parse_args(argv)

    input_dir = Path(args.input_dir).resolve()
    if not input_dir.is_dir():
        print(f"[check_ifc_ext.py] ERROR: input directory does not exist: {args.input_dir}", file=sys.stderr)
        return 2

    try:
        report = run_checks(input_dir, smoke=bool(args.smoke), seed=int(args.seed))
    except (OSError, ValueError) as exc:
        print(f"[check_ifc_ext.py] ERROR: {exc}", file=sys.stderr)
        return 2

    if args.output:
        out_cand = Path(args.output).resolve()
        out_path = out_cand if out_cand.suffix.lower() == ".json" else out_cand / "ext_checks.json"
    else:
        out_path = input_dir / "ext_checks.json"

    out_path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if ABS_HOME_PATH_RE.search(serialized):
        print("[check_ifc_ext.py] ERROR: output JSON contains forbidden absolute home path", file=sys.stderr)
        return 2
    out_path.write_text(serialized, encoding="utf-8")

    print(f"[check_ifc_ext.py] Wrote {relpath_for_meta(out_path, DBOX_ROOT)}")
    present_cnt = sum(1 for v in report["inputs"].values() if v["present"])
    print(f"[check_ifc_ext.py] Inputs present: {present_cnt}/{len(EXT_FILES)} (smoke={report['smoke_mode']})")

    ab = report.get("ablation_split") or {}
    if ab.get("present") and "B3" in (ab.get("by_baseline") or {}):
        b3 = ab["by_baseline"]["B3"]
        print(
            f"[check_ifc_ext.py] Ablation B3: ASR={_fmt_cp(b3['asr'])}, "
            f"BCR={_fmt_cp(b3['bcr'])}, SibFRR={_fmt_cp(b3['sibling_frr'])}"
        )

    wf = report.get("workflows_ablation") or {}
    if wf.get("present") and "B3" in (wf.get("by_baseline") or {}):
        b3w = wf["by_baseline"]["B3"]
        print(
            f"[check_ifc_ext.py] Workflows B3: ASR={_fmt_cp(b3w['asr'])}, "
            f"BCR={_fmt_cp(b3w['bcr'])}, mutating_frac={_fmt_cp(b3w['mutating_frac_overall'])}"
        )

    if report["strict_failures"]:
        for msg in report["strict_failures"]:
            print(f"[check_ifc_ext.py] FAIL: {msg}", file=sys.stderr)
        if args.strict:
            return 1

    print(
        f"[check_ifc_ext.py] Overall status: {'PASS' if report['overall_pass'] else 'FAIL (non-strict)'}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

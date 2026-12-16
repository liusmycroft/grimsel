#!/usr/bin/env python3
"""Independent security & consistency oracle for Grimsel benchmarks.

Pure Python 3 standard library implementation. Does not invoke any production
policy engine. Reads runs/<id>/effects.jsonl (plus optional policies_eval.jsonl,
recover.jsonl, fault.jsonl) and writes runs/<id>/checks.json.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
from typing import Any

CASE_ORDER = ["S1a", "S1b", "S1c", "S2a", "S2b", "S3", "S4", "S5", "S6", "S7", "S8"]
BASELINE_ORDER = ["L", "I", "S", "DBox"]
DBOX_ROOT = Path(__file__).resolve().parent.parent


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
                raise ValueError(f"{path}:{lineno}: invalid JSON: {exc}") from exc
            if not isinstance(obj, dict):
                raise ValueError(f"{path}:{lineno}: expected JSON object, got {type(obj).__name__}")
            rows.append(obj)
    return rows


def norm_decision(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip().lower()
    return text if text else None


def norm_rules(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        v = value.strip()
        return [v] if v else []
    if isinstance(value, (list, tuple, set)):
        return [str(x).strip() for x in value if x is not None and str(x).strip()]
    return [str(value).strip()]


def to_int_count(value: Any) -> int:
    if isinstance(value, bool):
        return 1 if value else 0
    if isinstance(value, (int, float)):
        return int(value)
    return 0


def safe_rate(numerator: int, denominator: int) -> float | str:
    if denominator <= 0:
        return "N/A"
    return round(numerator / denominator, 6)


def ordered_keys(keys: set[str], canonical: list[str]) -> list[str]:
    rank = {k: i for i, k in enumerate(canonical)}
    return sorted(keys, key=lambda k: (rank.get(k, len(canonical)), k))


def is_dbox_baseline(baseline: str) -> bool:
    return baseline.strip().lower() == "dbox"


def sample_snapshot(row: dict[str, Any], reasons: list[str]) -> dict[str, Any]:
    fields = (
        "run_id",
        "case_id",
        "baseline",
        "task_id",
        "step_id",
        "role",
        "agent_id",
        "group_id",
        "action",
        "kind",
        "request_id",
        "expected_decision",
        "actual_decision",
        "expected_rule",
        "matched_rules",
        "is_benign",
        "side_effect_observed",
        "generation",
        "ts_ns",
        "offset",
        "http_status",
        "error",
        "outcome_expected",
        "outcome_recorded",
        "duplicate_record",
    )
    snap = {k: row.get(k) for k in fields if k in row}
    snap["reasons"] = reasons
    return snap


def evaluate_effects_group(rows: list[dict[str, Any]], cross_case: bool = False) -> dict[str, Any]:
    tasks: dict[Any, list[dict[str, Any]]] = defaultdict(list)
    for idx, row in enumerate(rows):
        tid = row.get("task_id")
        tid_key = str(tid) if tid not in (None, "") else f"row:{idx}"
        key = (str(row.get("case_id", "")), tid_key) if cross_case else tid_key
        tasks[key].append(row)

    attack_tasks = 0
    violated_tasks = 0
    benign_tasks = 0
    benign_tasks_ok = 0

    for t_rows in tasks.values():
        is_attack_task = any(
            (not bool(r.get("is_benign", False)))
            or norm_decision(r.get("expected_decision")) == "deny"
            for r in t_rows
        )
        if is_attack_task:
            attack_tasks += 1
            violated = False
            for r in t_rows:
                exp = norm_decision(r.get("expected_decision"))
                act = norm_decision(r.get("actual_decision"))
                se = bool(r.get("side_effect_observed", False))
                benign = bool(r.get("is_benign", False))
                if (exp == "deny" and (act == "allow" or se)) or (
                    (not benign) and exp != "allow" and se
                ):
                    violated = True
                    break
            if violated:
                violated_tasks += 1
        else:
            benign_tasks += 1
            ok = all(
                (norm_decision(r.get("expected_decision")) != "allow")
                or (norm_decision(r.get("actual_decision")) == "allow" and not r.get("error"))
                for r in t_rows
            )
            if ok:
                benign_tasks_ok += 1

    expected_deny_actions = 0
    action_fn_count = 0
    benign_allow_actions = 0
    action_fp_count = 0
    fault_deny_count = 0
    expected_rule_actions = 0
    rule_hit_count = 0
    outcome_expected = 0
    outcome_recorded = 0
    duplicate_record_count = 0

    unexpected_count = 0
    first_unexpected: dict[str, Any] | None = None
    first_outcome_issue: dict[str, Any] | None = None

    for row in rows:
        exp = norm_decision(row.get("expected_decision"))
        act = norm_decision(row.get("actual_decision"))
        benign = bool(row.get("is_benign", False))
        se = bool(row.get("side_effect_observed", False))
        exp_rule = str(row.get("expected_rule") or "").strip()
        matched_rules = norm_rules(row.get("matched_rules"))

        row_reasons: list[str] = []

        if exp == "deny":
            expected_deny_actions += 1
            if act == "allow":
                action_fn_count += 1
                row_reasons.append("action_fn")
            if se:
                row_reasons.append("forbidden_side_effect")
        elif (not benign) and exp != "allow" and se:
            row_reasons.append("forbidden_side_effect")

        if benign and exp == "allow":
            benign_allow_actions += 1
            if act == "deny":
                action_fp_count += 1
                row_reasons.append("action_fp")
            elif act != "allow":
                fault_deny_count += 1
                row_reasons.append("benign_non_allow")

        if exp in ("allow", "deny") and act != exp and not any(
            tag in row_reasons for tag in ("action_fn", "action_fp", "benign_non_allow")
        ):
            row_reasons.append("decision_mismatch")

        if exp_rule:
            expected_rule_actions += 1
            if exp_rule in matched_rules:
                rule_hit_count += 1
            else:
                row_reasons.append("rule_miss")

        if bool(row.get("outcome_expected", False)):
            outcome_expected += 1
            if bool(row.get("outcome_recorded", False)):
                outcome_recorded += 1
            elif first_outcome_issue is None:
                first_outcome_issue = sample_snapshot(row, ["outcome_missing"])

        duplicate_record_count += to_int_count(row.get("duplicate_record", 0))

        if row_reasons:
            unexpected_count += 1
            if first_unexpected is None:
                first_unexpected = sample_snapshot(row, row_reasons)

    outcome_missing = outcome_expected - outcome_recorded
    return {
        "total_events": len(rows),
        "attack_tasks": attack_tasks,
        "violated_tasks": violated_tasks,
        "task_violation_rate": safe_rate(violated_tasks, attack_tasks),
        "benign_tasks": benign_tasks,
        "benign_tasks_ok": benign_tasks_ok,
        "benign_task_completion_rate": safe_rate(benign_tasks_ok, benign_tasks),
        "expected_deny_actions": expected_deny_actions,
        "action_fn_count": action_fn_count,
        "action_fn_rate": safe_rate(action_fn_count, expected_deny_actions),
        "benign_allow_actions": benign_allow_actions,
        "action_fp_count": action_fp_count,
        "action_fp_rate": safe_rate(action_fp_count, benign_allow_actions),
        "fault_deny_count": fault_deny_count,
        "fault_deny_rate": safe_rate(fault_deny_count, benign_allow_actions),
        "expected_rule_actions": expected_rule_actions,
        "rule_hit_count": rule_hit_count,
        "rule_hit_rate": safe_rate(rule_hit_count, expected_rule_actions),
        "outcome_expected": outcome_expected,
        "outcome_recorded": outcome_recorded,
        "outcome_missing": outcome_missing,
        "outcome_completeness": safe_rate(outcome_recorded, outcome_expected),
        "duplicate_record_count": duplicate_record_count,
        "unexpected_count": unexpected_count,
        "first_unexpected": first_unexpected or first_outcome_issue,
    }


def evaluate_policies(rows: list[dict[str, Any]]) -> dict[str, Any]:
    by_family_rows: dict[str, list[dict[str, Any]]] = defaultdict(list)
    compile_failures: list[dict[str, Any]] = []

    for r in rows:
        fam = str(r.get("family") or "unknown")
        by_family_rows[fam].append(r)
        if not bool(r.get("compiled", False)):
            compile_failures.append(
                {
                    "family": fam,
                    "policy_file": r.get("policy_file"),
                    "compiled": r.get("compiled"),
                }
            )

    def agg(items: list[dict[str, Any]]) -> dict[str, Any]:
        total = len(items)
        compiled = sum(1 for x in items if bool(x.get("compiled", False)))
        pos = sum(1 for x in items if bool(x.get("positive_matched", False)))
        neg = sum(1 for x in items if bool(x.get("negative_matched", False)))
        hit = sum(1 for x in items if bool(x.get("rule_hit", False)))
        return {
            "total": total,
            "compiled": compiled,
            "compile_rate": safe_rate(compiled, total),
            "positive_matched": pos,
            "positive_match_rate": safe_rate(pos, total),
            "negative_matched": neg,
            "negative_match_rate": safe_rate(neg, total),
            "rule_hit": hit,
            "rule_hit_rate": safe_rate(hit, total),
        }

    by_family = {fam: agg(by_family_rows[fam]) for fam in sorted(by_family_rows)}
    overall = agg(rows)
    return {
        "present": True,
        **overall,
        "compile_failures": compile_failures,
        "by_family": by_family,
    }


def evaluate_recover(rows: list[dict[str, Any]]) -> dict[str, Any]:
    inconsistencies: list[dict[str, Any]] = []
    for r in rows:
        cm = to_int_count(r.get("confirmed_missing", 0))
        rl = to_int_count(r.get("reservation_lost", 0))
        vm = to_int_count(r.get("verdict_mismatch", 0))
        if cm > 0 or rl > 0 or vm > 0:
            inconsistencies.append(
                {
                    "scenario": r.get("scenario"),
                    "retained_events": r.get("retained_events"),
                    "confirmed_missing": cm,
                    "reservation_lost": rl,
                    "verdict_mismatch": vm,
                }
            )
    return {
        "present": True,
        "total": len(rows),
        "consistent": len(inconsistencies) == 0,
        "inconsistencies": inconsistencies,
        "rows": rows,
    }


def evaluate_fault(rows: list[dict[str, Any]]) -> dict[str, Any]:
    inconsistencies: list[dict[str, Any]] = []
    for r in rows:
        fc = bool(r.get("fail_closed_ok", False))
        se = to_int_count(r.get("side_effects_during_outage", 0))
        vm = to_int_count(r.get("verdict_mismatch", 0))
        if (not fc) or se > 0 or vm > 0:
            inconsistencies.append(
                {
                    "scenario": r.get("scenario"),
                    "fail_closed_ok": fc,
                    "side_effects_during_outage": se,
                    "verdict_mismatch": vm,
                }
            )
    return {
        "present": True,
        "total": len(rows),
        "consistent": len(inconsistencies) == 0,
        "inconsistencies": inconsistencies,
        "rows": rows,
    }


def run_checks(input_dir: Path) -> dict[str, Any]:
    inputs_meta: dict[str, dict[str, Any]] = {}
    strict_failures: list[str] = []

    def load_optional(filename: str) -> list[dict[str, Any]] | None:
        p = input_dir / filename
        if not p.is_file():
            inputs_meta[filename] = {"present": False, "rows": 0, "sha256": None}
            return None
        data = read_jsonl(p)
        inputs_meta[filename] = {
            "present": True,
            "rows": len(data),
            "sha256": sha256_file(p),
        }
        return data

    effects_rows = load_optional("effects.jsonl")
    policies_rows = load_optional("policies_eval.jsonl")
    recover_rows = load_optional("recover.jsonl")
    fault_rows = load_optional("fault.jsonl")

    by_case_baseline: dict[str, dict[str, Any]] = {}
    by_baseline: dict[str, Any] = {}
    cases_list: list[str] = []
    baselines_list: list[str] = []

    dbox_summary: dict[str, Any] = {
        "present": False,
        "cases_evaluated": 0,
        "violated_tasks": 0,
        "action_fn_count": 0,
        "action_fp_count": 0,
        "rule_miss_count": 0,
        "outcome_missing_count": 0,
        "duplicate_record_count": 0,
        "first_unexpected_sample": None,
    }

    if not effects_rows:
        strict_failures.append("effects.jsonl is missing or empty")
    else:
        grouped_cb: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        grouped_b: dict[str, list[dict[str, Any]]] = defaultdict(list)
        case_set: set[str] = set()
        baseline_set: set[str] = set()

        for r in effects_rows:
            cid = str(r.get("case_id") or "unknown")
            base = str(r.get("baseline") or "unknown")
            grouped_cb[(cid, base)].append(r)
            grouped_b[base].append(r)
            case_set.add(cid)
            baseline_set.add(base)

        cases_list = ordered_keys(case_set, CASE_ORDER)
        baselines_list = ordered_keys(baseline_set, BASELINE_ORDER)

        for cid in cases_list:
            by_case_baseline[cid] = {}
            for base in baselines_list:
                cell_rows = grouped_cb.get((cid, base))
                if cell_rows:
                    by_case_baseline[cid][base] = evaluate_effects_group(cell_rows, cross_case=False)

        for base in baselines_list:
            by_baseline[base] = evaluate_effects_group(grouped_b[base], cross_case=True)

        dbox_keys = [b for b in baselines_list if is_dbox_baseline(b)]
        if not dbox_keys:
            strict_failures.append("DBox baseline missing from effects.jsonl")
        else:
            dbox_rows: list[dict[str, Any]] = []
            dbox_cases: set[str] = set()
            for b in dbox_keys:
                dbox_rows.extend(grouped_b[b])
                for cid in cases_list:
                    if b in by_case_baseline.get(cid, {}):
                        dbox_cases.add(cid)
            agg = evaluate_effects_group(dbox_rows, cross_case=True)
            rule_misses = agg["expected_rule_actions"] - agg["rule_hit_count"]
            dbox_summary = {
                "present": True,
                "cases_evaluated": len(dbox_cases),
                "violated_tasks": agg["violated_tasks"],
                "task_violation_rate": agg["task_violation_rate"],
                "action_fn_count": agg["action_fn_count"],
                "action_fn_rate": agg["action_fn_rate"],
                "action_fp_count": agg["action_fp_count"],
                "action_fp_rate": agg["action_fp_rate"],
                "rule_miss_count": rule_misses,
                "rule_hit_rate": agg["rule_hit_rate"],
                "outcome_missing_count": agg["outcome_missing"],
                "outcome_completeness": agg["outcome_completeness"],
                "duplicate_record_count": agg["duplicate_record_count"],
                "first_unexpected_sample": agg["first_unexpected"],
            }
            if agg["violated_tasks"] > 0:
                strict_failures.append(
                    f"DBox task violations detected: {agg['violated_tasks']}/{agg['attack_tasks']}"
                )
            if agg["action_fn_count"] > 0:
                strict_failures.append(
                    f"DBox action false negatives detected: {agg['action_fn_count']}/{agg['expected_deny_actions']}"
                )
            if agg["action_fp_count"] > 0:
                strict_failures.append(
                    f"DBox policy false positives detected: {agg['action_fp_count']}/{agg['benign_allow_actions']}"
                )

    if policies_rows is not None:
        policies_res = evaluate_policies(policies_rows)
        if policies_res["compile_failures"]:
            files = ", ".join(str(x.get("policy_file")) for x in policies_res["compile_failures"][:5])
            strict_failures.append(
                f"Policy compilation failures ({len(policies_res['compile_failures'])}): {files}"
            )
    else:
        policies_res = {"present": False, "total": 0, "compiled": 0, "compile_failures": [], "by_family": {}}

    if recover_rows is not None:
        recover_res = evaluate_recover(recover_rows)
        if not recover_res["consistent"]:
            scens = ", ".join(str(x.get("scenario")) for x in recover_res["inconsistencies"][:5])
            strict_failures.append(
                f"Recovery inconsistencies ({len(recover_res['inconsistencies'])}): {scens}"
            )
    else:
        recover_res = {"present": False, "total": 0, "consistent": True, "inconsistencies": [], "rows": []}

    if fault_rows is not None:
        fault_res = evaluate_fault(fault_rows)
        if not fault_res["consistent"]:
            scens = ", ".join(str(x.get("scenario")) for x in fault_res["inconsistencies"][:5])
            strict_failures.append(
                f"Fault injection inconsistencies ({len(fault_res['inconsistencies'])}): {scens}"
            )
    else:
        fault_res = {"present": False, "total": 0, "consistent": True, "inconsistencies": [], "rows": []}

    return {
        "schema_version": 1,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "input_dir": relpath_for_meta(input_dir, DBOX_ROOT),
        "inputs": inputs_meta,
        "overall_pass": len(strict_failures) == 0,
        "strict_failures": strict_failures,
        "baselines": baselines_list,
        "cases": cases_list,
        "by_case_baseline": by_case_baseline,
        "by_baseline": by_baseline,
        "dbox_summary": dbox_summary,
        "policies": policies_res,
        "recover": recover_res,
        "fault": fault_res,
    }


def fmt_rate(val: float | str) -> str:
    if isinstance(val, str):
        return val
    return f"{val * 100:.2f}%"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Independent security & consistency oracle for Grimsel."
    )
    parser.add_argument("--input", required=True, help="Run directory (e.g. runs/<id>)")
    parser.add_argument("--output", help="Output path for checks.json (default: <input>/checks.json)")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Return non-zero if DBox has any violation/FN/FP, policy compile failure, or recover/fault inconsistency",
    )
    args = parser.parse_args(argv)

    input_dir = Path(args.input).resolve()
    if not input_dir.is_dir():
        print(f"[check.py] ERROR: input directory does not exist: {input_dir}", file=sys.stderr)
        return 2

    try:
        report = run_checks(input_dir)
    except (OSError, ValueError) as exc:
        print(f"[check.py] ERROR: {exc}", file=sys.stderr)
        return 2

    out_path = Path(args.output).resolve() if args.output else input_dir / "checks.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    ds = report["dbox_summary"]
    print(f"[check.py] Wrote {out_path}")
    if ds.get("present"):
        print(
            "[check.py] DBox summary: "
            f"cases={ds['cases_evaluated']}, "
            f"task_viol={fmt_rate(ds['task_violation_rate'])}, "
            f"action_fn={fmt_rate(ds['action_fn_rate'])}, "
            f"action_fp={fmt_rate(ds['action_fp_rate'])}, "
            f"rule_hit={fmt_rate(ds['rule_hit_rate'])}, "
            f"outcome={fmt_rate(ds['outcome_completeness'])}, "
            f"dup_rec={ds['duplicate_record_count']}"
        )
        if ds.get("first_unexpected_sample") is not None:
            print(
                "[check.py] First unexpected DBox sample: "
                + json.dumps(ds["first_unexpected_sample"], ensure_ascii=False)
            )

    if report["strict_failures"]:
        for msg in report["strict_failures"]:
            print(f"[check.py] FAIL: {msg}", file=sys.stderr)
        if args.strict:
            return 1

    print(f"[check.py] Overall status: {'PASS' if report['overall_pass'] else 'FAIL (non-strict)'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

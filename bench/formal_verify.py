#!/usr/bin/env python3
"""TLA+ 形式化验证一键复现打包，导出 formal_summary.json。

Live 模式（本机有 java + tla2tools.jar）：
  SANY 语法/语义检查 -> 主配置 DboxDelegIfc.cfg（8 条不变式全量穷举；smoke 改用
  DboxDelegIfc_Sensitivity.cfg 加速）-> 灵敏度配置 DboxDelegIfc_Sensitivity.cfg
  -> 派生对照 MaxSteps=4, MaxFanout=2（非 smoke）-> 全部 13 条 WitnessView
  取反证人（smoke 仅前 3 条）。
Verify-recorded 模式（显式指定或 auto 且无 jar）：
  解析 formal/README.md 固化 TLC 结果并核对 .tla/.cfg 定义与参数一致性，固化当前 SHA-256。
每次 TLC 均将 .tla 拷贝至临时目录运行（-metadir 指向临时目录），结束后彻底清理。
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
FORMAL = REPO / "formal"
TLA = FORMAL / "DboxDelegIfc.tla"
CFG = FORMAL / "DboxDelegIfc.cfg"
SENS_CFG = FORMAL / "DboxDelegIfc_Sensitivity.cfg"
README = FORMAL / "README.md"

INVARIANTS = [
    "TypeOK",
    "InvT1_DelegationAttenuation",
    "InvT2_NoTruncation",
    "InvT3_TaintMonotonicity",
    "InvT4_RobustDeclassification",
    "InvT5_SinkNoninterference",
    "InvT6_SnapshotRollbackPreservesState",
    "InvLockstep",
]
WITNESSES = [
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
SMOKE_WITNESSES = WITNESSES[:3]
BOUNDED_KEYS = ["MaxHops", "MaxFanout", "MaxEpoch", "MaxBits", "MaxLog", "MaxSteps"]

RE_STATS = re.compile(
    r"([\d,]+) states generated, ([\d,]+) distinct states found, ([\d,]+) states left on queue"
)
RE_DEPTH = re.compile(r"depth of the complete state graph search is (\d+)")
RE_FP = re.compile(r"based on the actual fingerprints:\s*val = ([^\s`]+)")
RE_FP_OPT = re.compile(r"calculated \(optimistic\):\s*val = ([^\s`]+)")
RE_FINISHED = re.compile(r"Finished in (?:(\d+)h\s*)?(?:(\d+)min\s*)?(\d+)s")
RE_STATE = re.compile(r"(?m)^State (\d+):")
NO_ERROR = "Model checking completed. No error has been found."


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def find_jar(cli_jar):
    candidates = []
    if cli_jar:
        candidates.append(Path(cli_jar))
    env = os.environ.get("TLA2TOOLS_JAR")
    if env:
        candidates.append(Path(env))
    candidates += [
        FORMAL / "tla2tools.jar",
        Path("/tmp/tla2tools.jar"),
        Path.home() / "tla2tools.jar",
        Path.home() / ".tla" / "tla2tools.jar",
    ]
    for c in candidates:
        if c.is_file():
            return c
    return None


def stage_tla(workdir):
    workdir.mkdir(parents=True, exist_ok=True)
    local_tla = workdir / TLA.name
    shutil.copy2(TLA, local_tla)
    return local_tla


def run_java(jar, main_class, extra_args, workdir, timeout):
    workdir.mkdir(parents=True, exist_ok=True)
    cmd = ["java", "-XX:+UseParallelGC", "-Xmx4g", "-cp", str(jar), main_class]
    cmd += extra_args
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            cmd, cwd=str(workdir), capture_output=True, text=True, timeout=timeout
        )
        rc, out = proc.returncode, proc.stdout + proc.stderr
    except subprocess.TimeoutExpired:
        rc, out = -1, "TIMEOUT after %ss" % timeout
    return {"rc": rc, "out": out, "wall": time.monotonic() - t0}


def tlc_run(jar, cfg_path, workdir, timeout):
    local_tla = stage_tla(workdir)
    return run_java(
        jar,
        "tlc2.TLC",
        [
            "-config",
            str(cfg_path),
            "-workers",
            "auto",
            "-deadlock",
            "-cleanup",
            "-metadir",
            str(workdir / "meta"),
            str(local_tla),
        ],
        workdir,
        timeout,
    )


def parse_finished(out, wall):
    m = RE_FINISHED.search(out)
    if m:
        h = int(m.group(1) or 0)
        mi = int(m.group(2) or 0)
        s = int(m.group(3))
        total = h * 3600 + mi * 60 + s
        if total > 0:
            return float(total)
    return round(wall, 1)


def parse_stats(out, wall):
    m = RE_STATS.search(out)
    if not m:
        return None
    d = RE_DEPTH.search(out)
    fp = RE_FP.search(out) or RE_FP_OPT.search(out)
    return {
        "states_generated": int(m.group(1).replace(",", "")),
        "distinct_states": int(m.group(2).replace(",", "")),
        "states_left_on_queue": int(m.group(3).replace(",", "")),
        "search_depth": int(d.group(1)) if d else None,
        "fp_collision_bound": fp.group(1) if fp else None,
        "elapsed_secs": parse_finished(out, wall),
    }


def cfg_const(text, key):
    m = re.search(r"(?m)^\s*%s\s*=\s*(\d+)\s*$" % key, text)
    return int(m.group(1)) if m else None


def witness_cfg_text(name):
    text = CFG.read_text(encoding="utf-8")
    text = text.replace("VIEW MainView", "VIEW WitnessView")
    text = re.sub(r"(?m)^INVARIANT\s+\w+\s*(?:\n|$)", "", text)
    return text.rstrip() + "\n\nINVARIANT %s\n" % name


def run_witness(jar, name, workdir):
    workdir.mkdir(parents=True, exist_ok=True)
    cfg_path = workdir / ("Witness_%s.cfg" % name)
    cfg_path.write_text(witness_cfg_text(name), encoding="utf-8")
    r = tlc_run(jar, cfg_path, workdir, timeout=300)
    violated = ("Invariant %s is violated." % name) in r["out"]
    states = RE_STATE.findall(r["out"])
    steps = (max(int(s) for s in states) - 1) if states else None
    return {
        "name": name,
        "violated_reachable": violated and r["rc"] != 0,
        "trace_steps": steps,
        "elapsed_secs": parse_finished(r["out"], r["wall"]),
    }


def run_invariant_cfg(jar, cfg_path, label, workdir, timeout):
    r = tlc_run(jar, cfg_path, workdir, timeout)
    stats = parse_stats(r["out"], r["wall"])
    ok = r["rc"] == 0 and NO_ERROR in r["out"] and stats is not None
    text = Path(cfg_path).read_text(encoding="utf-8")
    entry = {
        "config": label,
        "max_steps": cfg_const(text, "MaxSteps"),
        "max_fanout": cfg_const(text, "MaxFanout"),
        "states_generated": stats["states_generated"] if stats else None,
        "distinct_states": stats["distinct_states"] if stats else None,
        "search_depth": stats["search_depth"] if stats else None,
        "states_left_on_queue": stats["states_left_on_queue"] if stats else None,
        "elapsed_secs": stats["elapsed_secs"] if stats else round(r["wall"], 1),
        "passed": bool(ok and stats and stats["states_left_on_queue"] == 0),
    }
    return r, stats, ok, entry


def live_mode(jar, smoke, td, errors):
    sany_dir = td / "sany"
    sany_tla = stage_tla(sany_dir)
    sany = run_java(jar, "tla2sany.SANY", [str(sany_tla)], sany_dir, timeout=120)
    sany_passed = sany["rc"] == 0
    if not sany_passed:
        errors.append("SANY failed (rc=%s)" % sany["rc"])

    sens_label = "formal/DboxDelegIfc_Sensitivity.cfg"
    witnesses = []
    sensitivity = []
    main_stats = None
    main_ok = False
    main_out = ""

    if smoke:
        with ThreadPoolExecutor(max_workers=4) as pool:
            fut_sens = pool.submit(
                run_invariant_cfg, jar, SENS_CFG, sens_label, td / "sens", 180
            )
            fut_wits = [
                pool.submit(run_witness, jar, w, td / ("wit_" + w))
                for w in SMOKE_WITNESSES
            ]
            r_sens, sens_stats, sens_ok, sens_entry = fut_sens.result()
            witnesses = [f.result() for f in fut_wits]
        sensitivity.append(sens_entry)
        if not sens_ok:
            errors.append("sensitivity cfg run failed")
        if sens_stats and sens_stats["states_left_on_queue"] != 0:
            errors.append("sensitivity cfg queue not drained")
        main_out, main_stats, main_ok = r_sens["out"], sens_stats, sens_ok
    else:
        r_main, main_stats, main_ok, _ = run_invariant_cfg(
            jar, CFG, "formal/DboxDelegIfc.cfg", td / "main", 900
        )
        main_out = r_main["out"]
        if not main_ok:
            errors.append("main cfg run failed (rc=%s)" % r_main["rc"])
        if main_stats and main_stats["states_left_on_queue"] != 0:
            errors.append("main cfg queue not drained")

        _, _, sens_ok, sens_entry = run_invariant_cfg(
            jar, SENS_CFG, sens_label, td / "sens", 180
        )
        sensitivity.append(sens_entry)
        if not sens_ok or not sens_entry["passed"]:
            errors.append("sensitivity cfg run failed")

        fan2_dir = td / "fanout2"
        fan2_dir.mkdir(parents=True, exist_ok=True)
        fan2_cfg = fan2_dir / "DboxDelegIfc_Sensitivity_Fanout2.cfg"
        fan2_text = re.sub(
            r"(?m)^(\s*MaxFanout\s*=\s*)1\b",
            r"\g<1>2",
            SENS_CFG.read_text(encoding="utf-8"),
            count=1,
        )
        fan2_cfg.write_text(fan2_text, encoding="utf-8")
        fan2_label = "derived:DboxDelegIfc_Sensitivity(MaxSteps=4,MaxFanout=2)"
        _, _, fan2_ok, fan2_entry = run_invariant_cfg(
            jar, fan2_cfg, fan2_label, fan2_dir, 180
        )
        sensitivity.append(fan2_entry)
        if not fan2_ok or not fan2_entry["passed"]:
            errors.append("MaxFanout=2 sensitivity contrast run failed")

        for w in WITNESSES:
            witnesses.append(run_witness(jar, w, td / ("wit_" + w)))

    for w in witnesses:
        if not w["violated_reachable"] or w["trace_steps"] is None or w["trace_steps"] < 1:
            errors.append("witness %s not violated/reachable" % w["name"])

    invariants = [
        {
            "name": n,
            "passed": bool(main_ok and ("Invariant %s is violated" % n) not in main_out),
        }
        for n in INVARIANTS
    ]
    if main_stats is None:
        errors.append("no parseable TLC statistics")
        main_stats = {
            "states_generated": None,
            "distinct_states": None,
            "search_depth": None,
            "states_left_on_queue": None,
            "fp_collision_bound": None,
            "elapsed_secs": None,
        }
    return sany_passed, main_stats, invariants, witnesses, sensitivity


def verify_recorded(errors):
    tla_text = TLA.read_text(encoding="utf-8")
    cfg_text = CFG.read_text(encoding="utf-8")
    sens_cfg_text = SENS_CFG.read_text(encoding="utf-8")
    readme = README.read_text(encoding="utf-8")

    for n in INVARIANTS + WITNESSES:
        if not re.search(r"(?m)^%s\s*==" % n, tla_text):
            errors.append("definition %s missing from .tla" % n)
    for n in INVARIANTS:
        if not re.search(r"(?m)^INVARIANT\s+%s\s*$" % n, cfg_text):
            errors.append("INVARIANT %s missing from DboxDelegIfc.cfg" % n)
        if not re.search(r"(?m)^INVARIANT\s+%s\s*$" % n, sens_cfg_text):
            errors.append("INVARIANT %s missing from DboxDelegIfc_Sensitivity.cfg" % n)
    for key in BOUNDED_KEYS:
        recorded = re.search(r"`%s = (\d+)`" % key, readme)
        current = cfg_const(cfg_text, key)
        if recorded is None or current is None or int(recorded.group(1)) != current:
            errors.append("cfg %s mismatches recorded README value" % key)

    stats = parse_stats(readme, 0.0)
    if stats is None or NO_ERROR not in readme:
        errors.append("recorded TLC statistics not found in README")
        stats = {
            "states_generated": None,
            "distinct_states": None,
            "search_depth": None,
            "states_left_on_queue": None,
            "fp_collision_bound": None,
            "elapsed_secs": None,
        }
    invariants = [
        {"name": n, "passed": n in readme and NO_ERROR in readme} for n in INVARIANTS
    ]
    witnesses = []
    for n in WITNESSES:
        m = re.search(
            r"\|\s*`%s`\s*\|[^|]*\|\s*Violated[^|]*\|\s*(\d+)\s*\|"
            r"\s*([0-9.]+)s\s*\|" % n,
            readme,
        )
        if m:
            witnesses.append(
                {
                    "name": n,
                    "violated_reachable": True,
                    "trace_steps": int(m.group(1)),
                    "elapsed_secs": float(m.group(2)),
                }
            )
        else:
            errors.append("recorded witness row %s not found in README" % n)
    return True, stats, invariants, witnesses, []


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--out",
        default=None,
        help="optional formal_summary.json output path (omit to verify without writing a file)",
    )
    ap.add_argument("--tla-jar", default=None, help="path to tla2tools.jar")
    ap.add_argument(
        "--mode", choices=["auto", "live", "verify-recorded"], default="auto"
    )
    ap.add_argument(
        "--smoke",
        action="store_true",
        help="SANY + sensitivity cfg + first 3 witnesses only",
    )
    args = ap.parse_args()

    for p in (TLA, CFG, SENS_CFG, README):
        if not p.is_file():
            print("ERROR: missing %s" % p.name, file=sys.stderr)
            return 2

    jar = find_jar(args.tla_jar)
    mode = args.mode
    if mode == "auto":
        mode = "live" if (jar and shutil.which("java")) else "verify-recorded"
    if mode == "live" and (jar is None or shutil.which("java") is None):
        print("ERROR: live mode requires java and tla2tools.jar", file=sys.stderr)
        return 2

    errors = []
    if mode == "live":
        with tempfile.TemporaryDirectory(prefix="dbox_formal_") as tmp:
            sany_passed, stats, invariants, witnesses, sensitivity = live_mode(
                jar, args.smoke, Path(tmp), errors
            )
        execution_mode = "live_tlc"
    else:
        sany_passed, stats, invariants, witnesses, sensitivity = verify_recorded(errors)
        execution_mode = "verified_recorded_log"

    cfg_file = (
        "formal/DboxDelegIfc_Sensitivity.cfg"
        if (execution_mode == "live_tlc" and args.smoke)
        else "formal/DboxDelegIfc.cfg"
    )
    summary = {
        "execution_mode": execution_mode,
        "smoke": bool(args.smoke),
        "sany_passed": bool(sany_passed),
        "tla_file": "formal/DboxDelegIfc.tla",
        "cfg_file": cfg_file,
        "tla_sha256": sha256(TLA),
        "cfg_sha256": sha256(CFG),
        "sensitivity_cfg_sha256": sha256(SENS_CFG),
        "states_generated": stats["states_generated"],
        "distinct_states": stats["distinct_states"],
        "search_depth": stats["search_depth"],
        "states_left_on_queue": stats["states_left_on_queue"],
        "fp_collision_bound": stats["fp_collision_bound"],
        "elapsed_secs": stats["elapsed_secs"],
        "all_invariants_passed": all(i["passed"] for i in invariants),
        "invariants": invariants,
        "witnesses": witnesses,
        "sensitivity": sensitivity,
    }
    payload = json.dumps(summary, indent=2, ensure_ascii=False) + "\n"
    forbidden = (
        os.sep + "Users" + os.sep,
        os.sep + "home" + os.sep,
        str(Path.home()),
        str(REPO),
    )
    if any(p and p in payload for p in forbidden):
        print("ERROR: personal absolute path leaked into summary", file=sys.stderr)
        return 2
    if errors:
        for e in errors:
            print("ERROR: %s" % e, file=sys.stderr)
        return 1

    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(payload, encoding="utf-8")
        dest_label = str(out)
    else:
        dest_label = "verified"
    print(
        "%s (mode=%s, smoke=%s, invariants=%d/%d, witnesses=%d/%d)"
        % (
            ("wrote %s" % dest_label) if args.out else "verified formal baseline",
            execution_mode,
            args.smoke,
            sum(i["passed"] for i in invariants),
            len(invariants),
            sum(w["violated_reachable"] for w in witnesses),
            len(witnesses),
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

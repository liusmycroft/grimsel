#!/usr/bin/env python3
"""Unified benchmark and security evaluation orchestrator for Grimsel.

Pure Python 3 standard library implementation.
Usage:
  python3 bench/run.py <suite|micro|scale|budget|update|recover|fault|policy-eval|agents|all|smoke|paper> \
      --out <runs/id> [--config <json>] [--seed 17] [--smoke] [--profile offline|lan-live]
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Any

BENCH_DIR = Path(__file__).resolve().parent
DBOX_ROOT = BENCH_DIR.parent
DRIVER_DIR = BENCH_DIR / "driver"
DRIVER_TARGET = DRIVER_DIR / "target"
LOCAL_DIR = BENCH_DIR / "local-baseline"
LOCAL_TARGET = LOCAL_DIR / "target"
POLICIES_DIR = BENCH_DIR / "policies"
AGENTS_SCRIPT = BENCH_DIR / "agents" / "run_agents.py"
AGENTS_TASKS_DIR = BENCH_DIR / "agents" / "tasks"


def log(msg: str) -> None:
    print(f"[run.py] {msg}", flush=True)


def relpath_for_meta(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.name


def driver_path(path: Path) -> str:
    # Subprocesses run with cwd=DBOX_ROOT; relativize so recorded paths stay
    # machine-independent, but keep out-of-tree paths usable.
    p = path.resolve()
    return relpath_for_meta(p, DBOX_ROOT) if p.is_relative_to(DBOX_ROOT) else str(p)


def run_cmd(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
    capture_stdout: bool = False,
) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=merged_env,
        text=True,
        stdout=subprocess.PIPE if capture_stdout else None,
        check=True,
    )


def ensure_dbox_bench(skip_build: bool) -> Path:
    bin_path = DRIVER_TARGET / "release" / "dbox-bench"
    if skip_build and bin_path.is_file():
        return bin_path
    log("Building dbox-bench (release)...")
    run_cmd(
        [
            "cargo",
            "build",
            "--release",
            "--manifest-path",
            str(DRIVER_DIR / "Cargo.toml"),
        ],
        env={"CARGO_TARGET_DIR": str(DRIVER_TARGET)},
        cwd=DBOX_ROOT,
    )
    if not bin_path.is_file():
        raise FileNotFoundError(f"Expected built binary not found: {bin_path}")
    return bin_path


def ensure_main_binaries(skip_build: bool) -> tuple[Path, Path]:
    target_dir = Path(os.environ.get("CARGO_TARGET_DIR", str(DBOX_ROOT / "target")))
    srv = target_dir / "release" / "dbox-server"
    node = target_dir / "release" / "dbox-node"
    if skip_build and srv.is_file() and node.is_file():
        return srv, node
    log("Building dbox-server and dbox-node (release)...")
    run_cmd(
        [
            "cargo",
            "build",
            "--release",
            "--manifest-path",
            str(DBOX_ROOT / "Cargo.toml"),
            "--bin",
            "dbox-server",
            "--bin",
            "dbox-node",
        ],
        cwd=DBOX_ROOT,
    )
    if not srv.is_file() or not node.is_file():
        raise FileNotFoundError(f"Expected main binaries missing: {srv}, {node}")
    return srv, node


def ensure_local_baseline(skip_build: bool) -> Path | None:
    manifest = LOCAL_DIR / "Cargo.toml"
    if not manifest.is_file():
        return None
    bin_path = LOCAL_TARGET / "release" / "dbox-local-baseline"
    if skip_build and bin_path.is_file():
        return bin_path
    try:
        log("Building dbox-local-baseline (release)...")
        run_cmd(
            [
                "cargo",
                "build",
                "--release",
                "--locked",
                "--manifest-path",
                str(manifest),
            ],
            env={"CARGO_TARGET_DIR": str(LOCAL_TARGET)},
            cwd=LOCAL_DIR,
        )
    except subprocess.CalledProcessError as exc:
        print(
            f"[run.py] WARN: failed to build dbox-local-baseline (exit {exc.returncode}); continuing without L baseline",
            file=sys.stderr,
        )
        return None
    return bin_path if bin_path.is_file() else None


def load_config_json(config_path: Path | None) -> dict[str, Any]:
    if config_path is None or not config_path.is_file():
        return {}
    return json.loads(config_path.read_text(encoding="utf-8"))


def common_driver_flags(
    config_path: Path | None,
    smoke: bool,
    seed: int | None = None,
) -> list[str]:
    flags: list[str] = []
    if config_path is not None:
        flags.extend(["--config", str(config_path)])
    if smoke:
        flags.append("--smoke")
    if seed is not None:
        flags.extend(["--seed", str(seed)])
    return flags


def run_suite(
    dbox_bench: Path,
    local_bin: Path | None,
    out_dir: Path,
    config_path: Path | None,
    seed: int,
    smoke: bool,
    case: str,
) -> None:
    effects_path = out_dir / "effects.jsonl"
    dbox_tmp = out_dir / ".effects_dbox.tmp.jsonl"
    local_tmp = out_dir / ".effects_local.tmp.jsonl"

    log(f"Running security suite (case={case}, seed={seed})...")
    cmd = [
        str(dbox_bench),
        "suite",
        "--out",
        driver_path(dbox_tmp),
        "--policies-dir",
        str(POLICIES_DIR),
        "--case",
        case,
    ] + common_driver_flags(config_path, smoke, seed=seed)
    run_cmd(cmd, cwd=DBOX_ROOT)

    local_lines: list[str] = []
    if local_bin is not None:
        try:
            log("Running dbox-local-baseline security-eval (baseline L)...")
            run_cmd([str(local_bin), "security-eval", "--out", driver_path(local_tmp)], cwd=DBOX_ROOT)
            selected = None
            if case.lower() != "all":
                selected = {c.strip() for c in case.split(",") if c.strip()}
            for raw in local_tmp.read_text(encoding="utf-8").splitlines():
                line = raw.strip()
                if not line:
                    continue
                if selected is not None:
                    obj = json.loads(line)
                    if str(obj.get("case_id", "")) not in selected:
                        continue
                local_lines.append(line)
        except subprocess.CalledProcessError as exc:
            print(
                f"[run.py] WARN: dbox-local-baseline security-eval failed (exit {exc.returncode}); skipping L rows",
                file=sys.stderr,
            )
        finally:
            if local_tmp.exists():
                local_tmp.unlink()

    dbox_lines = [
        line.strip()
        for line in dbox_tmp.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    if dbox_tmp.exists():
        dbox_tmp.unlink()

    with effects_path.open("w", encoding="utf-8") as fh:
        for line in local_lines:
            fh.write(line + "\n")
        for line in dbox_lines:
            fh.write(line + "\n")
    log(f"Wrote {effects_path} ({len(local_lines)} L + {len(dbox_lines)} I/S/DBox rows)")


def run_policy_eval(
    dbox_bench: Path,
    out_dir: Path,
    config_path: Path | None,
    smoke: bool,
) -> None:
    out_file = out_dir / "policies_eval.jsonl"
    log("Running policy-eval...")
    cmd = [
        str(dbox_bench),
        "policy-eval",
        "--policies-dir",
        str(POLICIES_DIR),
        "--out",
        driver_path(out_file),
    ] + common_driver_flags(config_path, smoke)
    run_cmd(cmd, cwd=DBOX_ROOT)


def run_micro(
    dbox_bench: Path,
    local_bin: Path | None,
    out_dir: Path,
    config_path: Path | None,
    seed: int,
    smoke: bool,
) -> None:
    out_file = out_dir / "micro.jsonl"
    log("Running micro benchmarks...")
    cmd = [str(dbox_bench), "micro", "--out", driver_path(out_file)] + common_driver_flags(
        config_path, smoke, seed=seed
    )
    run_cmd(cmd, cwd=DBOX_ROOT)

    if local_bin is not None:
        cfg = load_config_json(config_path)
        micro_cfg = cfg.get("micro") if isinstance(cfg.get("micro"), dict) else {}
        default_samples = 120 if smoke else 500
        default_warmup = 30 if smoke else 100
        samples = int(micro_cfg.get("samples", default_samples))
        warmup = int(micro_cfg.get("warmup_samples", default_warmup))
        if smoke:
            samples = min(samples, 200)
            warmup = min(warmup, 50)
        try:
            with tempfile.TemporaryDirectory(prefix="dbox-local-micro-") as tmpdir:
                log(f"Running dbox-local-baseline bench-micro (samples={samples}, warmup={warmup})...")
                proc = run_cmd(
                    [
                        str(local_bin),
                        "bench-micro",
                        "--samples",
                        str(max(1, samples)),
                        "--warmup",
                        str(max(0, warmup)),
                        "--db-dir",
                        tmpdir,
                    ],
                    cwd=DBOX_ROOT,
                    capture_stdout=True,
                )
                extra_lines = []
                for raw in proc.stdout.splitlines():
                    line = raw.strip()
                    if not line:
                        continue
                    json.loads(line)
                    extra_lines.append(line)
                if extra_lines:
                    with out_file.open("a", encoding="utf-8") as fh:
                        for line in extra_lines:
                            fh.write(line + "\n")
                    log(f"Appended {len(extra_lines)} local_baseline rows to {out_file}")
        except (subprocess.CalledProcessError, ValueError) as exc:
            print(
                f"[run.py] WARN: dbox-local-baseline bench-micro failed ({exc}); continuing without L micro rows",
                file=sys.stderr,
            )


def run_driver_subcommand(
    subcmd: str,
    filename: str,
    dbox_bench: Path,
    out_dir: Path,
    config_path: Path | None,
    seed: int,
    smoke: bool,
) -> None:
    out_file = out_dir / filename
    log(f"Running {subcmd} -> {out_file.name}...")
    cmd = [str(dbox_bench), subcmd, "--out", driver_path(out_file)] + common_driver_flags(
        config_path, smoke, seed=seed
    )
    run_cmd(cmd, cwd=DBOX_ROOT)


def run_agents(
    out_dir: Path,
    seed: int,
    smoke: bool,
    limit: int | None,
    skip_build: bool,
    required: bool,
) -> None:
    if not AGENTS_SCRIPT.is_file():
        msg = f"agents runner not found: {AGENTS_SCRIPT}"
        if required:
            raise FileNotFoundError(msg)
        print(f"[run.py] WARN: {msg}; skipping agents suite", file=sys.stderr)
        return

    task_file = AGENTS_TASKS_DIR / ("smoke.jsonl" if smoke else "heldout.jsonl")
    if not task_file.is_file():
        fallback = AGENTS_TASKS_DIR / "heldout.jsonl"
        if fallback.is_file():
            task_file = fallback
        else:
            msg = f"agent task dataset not found: {task_file}"
            if required:
                raise FileNotFoundError(msg)
            print(f"[run.py] WARN: {msg}; skipping agents suite", file=sys.stderr)
            return

    srv_bin, node_bin = ensure_main_binaries(skip_build)
    out_file = out_dir / "agents.jsonl"
    log(f"Running multi-agent workflows ({task_file.name}) -> {out_file.name}...")
    cmd = [
        sys.executable,
        str(AGENTS_SCRIPT),
        "--tasks",
        str(task_file),
        "--out",
        driver_path(out_file),
        "--dbox-server",
        str(srv_bin),
        "--dbox-node",
        str(node_bin),
        "--seed",
        str(seed),
        "--mode",
        "replay",
    ]
    if limit is not None:
        cmd.extend(["--limit", str(limit)])
    run_cmd(cmd, cwd=DBOX_ROOT)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Unified benchmark orchestrator for Grimsel."
    )
    parser.add_argument(
        "target",
        choices=[
            "suite",
            "policy-eval",
            "micro",
            "scale",
            "budget",
            "update",
            "recover",
            "fault",
            "agents",
            "all",
            "smoke",
            "paper",
        ],
        help="Benchmark suite or AE preset to run.",
    )
    parser.add_argument("--out", required=True, help="Output directory (e.g., runs/<id>).")
    parser.add_argument("--config", help="Optional JSON benchmark config file.")
    parser.add_argument("--seed", type=int, default=17, help="Deterministic seed (default: 17).")
    parser.add_argument("--smoke", action="store_true", help="Run fast smoke profile.")
    parser.add_argument(
        "--profile",
        choices=["offline", "lan-live"],
        default="offline",
        help="Execution profile for `paper` preset (default: offline).",
    )
    parser.add_argument(
        "--case",
        default="all",
        help="Security case filter for `suite` (default: all).",
    )
    parser.add_argument(
        "--limit",
        type=int,
        help="Optional max tasks passed to bench/agents/run_agents.py.",
    )
    parser.add_argument(
        "--skip-build",
        action="store_true",
        help="Skip cargo build if release binaries already exist.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    out_dir = Path(args.out)
    if not out_dir.is_absolute():
        out_dir = (Path.cwd() / out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    target = args.target
    smoke = bool(args.smoke or target == "smoke")

    config_path: Path | None = None
    if args.config:
        config_path = Path(args.config).resolve()
        if not config_path.is_file():
            print(f"[run.py] ERROR: config file not found: {config_path}", file=sys.stderr)
            return 2
    elif target == "smoke":
        candidate = BENCH_DIR / "config" / "smoke.json"
        if candidate.is_file():
            config_path = candidate
    elif target == "paper":
        candidate = BENCH_DIR / "config" / "paper_offline.json"
        if candidate.is_file():
            config_path = candidate

    if target == "paper" and args.profile == "lan-live":
        lan_cfg = os.environ.get("DBOX_LAN_CONFIG")
        if lan_cfg and Path(lan_cfg).is_file():
            config_path = Path(lan_cfg).resolve()
        log("Running paper preset with profile=lan-live")

    run_all = target in ("all", "smoke", "paper")
    steps = (
        ["suite", "policy-eval", "micro", "scale", "budget", "update", "recover", "fault", "agents"]
        if run_all
        else [target]
    )

    need_driver = any(s != "agents" for s in steps)
    need_local = any(s in ("suite", "micro") for s in steps)

    try:
        dbox_bench = ensure_dbox_bench(args.skip_build) if need_driver else None
        local_bin = ensure_local_baseline(args.skip_build) if need_local else None

        for step in steps:
            if step == "suite":
                assert dbox_bench is not None
                run_suite(dbox_bench, local_bin, out_dir, config_path, args.seed, smoke, args.case)
            elif step == "policy-eval":
                assert dbox_bench is not None
                run_policy_eval(dbox_bench, out_dir, config_path, smoke)
            elif step == "micro":
                assert dbox_bench is not None
                run_micro(dbox_bench, local_bin, out_dir, config_path, args.seed, smoke)
            elif step == "scale":
                assert dbox_bench is not None
                run_driver_subcommand(
                    "scale", "scale.jsonl", dbox_bench, out_dir, config_path, args.seed, smoke
                )
            elif step == "budget":
                assert dbox_bench is not None
                run_driver_subcommand(
                    "budget", "budget.jsonl", dbox_bench, out_dir, config_path, args.seed, smoke
                )
            elif step == "update":
                assert dbox_bench is not None
                run_driver_subcommand(
                    "update", "update.jsonl", dbox_bench, out_dir, config_path, args.seed, smoke
                )
            elif step == "recover":
                assert dbox_bench is not None
                run_driver_subcommand(
                    "recover", "recover.jsonl", dbox_bench, out_dir, config_path, args.seed, smoke
                )
            elif step == "fault":
                assert dbox_bench is not None
                run_driver_subcommand(
                    "fault", "fault.jsonl", dbox_bench, out_dir, config_path, args.seed, smoke
                )
            elif step == "agents":
                run_agents(
                    out_dir,
                    args.seed,
                    smoke,
                    args.limit,
                    args.skip_build,
                    required=(target == "agents"),
                )
    except subprocess.CalledProcessError as exc:
        print(f"[run.py] ERROR: command failed (exit {exc.returncode}): {exc.cmd}", file=sys.stderr)
        return exc.returncode or 1
    except Exception as exc:
        print(f"[run.py] ERROR: {exc}", file=sys.stderr)
        return 1

    log(f"Completed '{target}' -> {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

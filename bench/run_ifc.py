#!/usr/bin/env python3
"""Unified IFC & multi-hop delegation benchmark orchestrator for Grimsel.

Pure Python 3 standard library implementation (zero third-party dependencies).
Usage:
  python3 bench/run_ifc.py --profile smoke|offline --seed 17 --out runs/<id> [--skip-build]
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time

BENCH_DIR = Path(__file__).resolve().parent
DBOX_ROOT = BENCH_DIR.parent
PARENT_ROOT = DBOX_ROOT.parent

SKIP_DIRS = {"target", "__pycache__", ".git", "node_modules"}
SKIP_SUFFIXES = {".pyc", ".pyo", ".redb", ".log"}
SKIP_NAMES = {".DS_Store"}


def log(msg: str) -> None:
    print(f"[run_ifc.py] {msg}", flush=True)


def rel_or_abs(path: Path) -> str:
    resolved = path.resolve()
    try:
        return resolved.relative_to(DBOX_ROOT.resolve()).as_posix()
    except ValueError:
        return str(resolved)


def capture_cmd(cmd: list[str], cwd: Path | None = None) -> str:
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        return proc.stdout.strip() or "unavailable"
    except Exception:
        return "unavailable"


def cpu_model() -> str:
    sys_name = platform.system()
    if sys_name == "Darwin":
        brand = capture_cmd(["sysctl", "-n", "machdep.cpu.brand_string"])
        if brand != "unavailable":
            return brand
    elif sys_name == "Linux":
        cpuinfo = Path("/proc/cpuinfo")
        if cpuinfo.is_file():
            for line in cpuinfo.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.lower().startswith("model name"):
                    return line.split(":", 1)[1].strip()
    return platform.processor() or "unknown"


def compute_source_sha256(root: Path) -> str:
    files: list[Path] = []
    for top in ("crates", "formal", "bench"):
        base = root / top
        if not base.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            cur = Path(dirpath)
            for fname in sorted(filenames):
                if fname in SKIP_NAMES:
                    continue
                p = cur / fname
                if p.suffix in SKIP_SUFFIXES or not p.is_file():
                    continue
                files.append(p)
    files.sort(key=lambda p: p.relative_to(root).as_posix())
    h = hashlib.sha256()
    for p in files:
        rel = p.relative_to(root).as_posix().encode("utf-8")
        h.update(rel + b"\0")
        with p.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        h.update(b"\0")
    return h.hexdigest()


def dogwood_crate_version(root: Path) -> str:
    cargo_toml = root / "Cargo.toml"
    if cargo_toml.is_file():
        import re
        m = re.search(
            r'^dogwood-language\s*=\s*\{[^}]*version\s*=\s*"=?([^"]+)"',
            cargo_toml.read_text(encoding="utf-8", errors="ignore"),
            re.M,
        )
        if m:
            return f"crates.io:{m.group(1)}"
    return "unavailable"


def write_manifest(out_dir: Path, profile: str, seed: int, run_id: str | None = None) -> Path:
    manifest = {
        "run_id": run_id or out_dir.name,
        "profile": profile,
        "seed": seed,
        "source_sha256": compute_source_sha256(DBOX_ROOT),
        "box_commit": capture_cmd(["git", "rev-parse", "--short", "HEAD"], cwd=PARENT_ROOT / "grimsel-box"),
        "dogwood_commit": dogwood_crate_version(DBOX_ROOT),
        "os": f"{platform.system()}-{platform.release()}",
        "arch": platform.machine(),
        "cpu": cpu_model(),
        "rustc_version": capture_cmd(["rustc", "--version"], cwd=DBOX_ROOT),
        "created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    payload = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    forbidden = (
        os.sep + "Users" + os.sep,
        os.sep + "home" + os.sep,
        str(Path.home()),
    )
    if any(tok and tok in payload for tok in forbidden):
        raise RuntimeError("manifest.json contains forbidden user home absolute path")
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "manifest.json"
    path.write_text(payload, encoding="utf-8")
    return path


def run_step(
    label: str,
    cmd: list[str],
    timings: list[tuple[str, float]],
    *,
    env: dict[str, str] | None = None,
) -> None:
    log(f"START {label}: {' '.join(cmd)}")
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    t0 = time.monotonic()
    proc = subprocess.run(cmd, cwd=str(DBOX_ROOT), env=merged_env)
    elapsed = time.monotonic() - t0
    if proc.returncode != 0:
        log(f"FAIL  {label} (exit={proc.returncode}, elapsed={elapsed:.2f}s)")
        raise subprocess.CalledProcessError(proc.returncode, cmd)
    timings.append((label, elapsed))
    log(f"DONE  {label} (exit=0, elapsed={elapsed:.2f}s)")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="End-to-end IFC & multi-hop delegation benchmark orchestrator."
    )
    ap.add_argument(
        "--profile",
        choices=["smoke", "offline"],
        required=True,
        help="Execution profile: fast smoke or full paper offline.",
    )
    ap.add_argument("--seed", type=int, default=17, help="Deterministic seed (default: 17).")
    ap.add_argument("--out", required=True, help="Output directory (e.g. runs/ifc-eval-seed17).")
    ap.add_argument(
        "--skip-build",
        action="store_true",
        help="Skip cargo build if release binaries already exist.",
    )
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.seed < 0:
        print(f"[run_ifc.py] ERROR: --seed must be non-negative, got {args.seed}", file=sys.stderr)
        return 2

    smoke = args.profile == "smoke"
    out_dir = Path(args.out)
    if not out_dir.is_absolute():
        out_dir = (Path.cwd() / out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    run_id = out_dir.name
    out_arg = rel_or_abs(out_dir)

    main_target = Path(os.environ.get("CARGO_TARGET_DIR", str(DBOX_ROOT / "target")))
    driver_target = BENCH_DIR / "driver" / "target"
    srv_bin = main_target / "release" / "dbox-server"
    node_bin = main_target / "release" / "dbox-node"
    bench_bin = driver_target / "release" / "dbox-bench"

    perf_cfg = "bench/config/smoke_ifc.json" if smoke else "bench/config/paper_ifc_offline.json"
    tasks_file = (
        "bench/agents/tasks/ifc_smoke.jsonl" if smoke else "bench/agents/tasks/ifc_heldout.jsonl"
    )
    diff_seeds = (
        "17,29,43" if args.seed == 17 else f"{args.seed},{args.seed + 12},{args.seed + 26}"
    )
    smoke_flag = ["--smoke"] if smoke else []

    timings: list[tuple[str, float]] = []
    t_all = time.monotonic()

    try:
        # 1. Build check
        if not args.skip_build:
            run_step(
                "1a. build dbox-server & dbox-node",
                ["cargo", "build", "--release", "--offline", "-p", "dbox-server", "-p", "dbox-node"],
                timings,
            )
            run_step(
                "1b. build dbox-bench",
                [
                    "cargo",
                    "build",
                    "--release",
                    "--offline",
                    "--manifest-path",
                    "bench/driver/Cargo.toml",
                ],
                timings,
                env={"CARGO_TARGET_DIR": str(driver_target)},
            )
        for label, path in (
            ("dbox-server", srv_bin),
            ("dbox-node", node_bin),
            ("dbox-bench", bench_bin),
        ):
            if not path.is_file():
                raise FileNotFoundError(f"required release binary not found ({label}): {rel_or_abs(path)}")

        srv_arg = rel_or_abs(srv_bin)
        node_arg = rel_or_abs(node_bin)
        bench_arg = rel_or_abs(bench_bin)

        # 2. Write manifest.json
        t0 = time.monotonic()
        manifest_path = write_manifest(out_dir, args.profile, args.seed, run_id=run_id)
        dt = time.monotonic() - t0
        timings.append(("2. write manifest.json", dt))
        log(f"DONE  2. write manifest.json -> {rel_or_abs(manifest_path)} (elapsed={dt:.2f}s)")

        # 3. Section 2: Security & ablation suite (42 cases x 7 baselines)
        run_step(
            "3. ifc-suite (security & ablation)",
            [
                bench_arg,
                "ifc-suite",
                "--out",
                f"{out_arg}/ifc_effects.jsonl",
                "--config",
                "bench/config/ifc_suite_config.toml",
                "--seed",
                str(args.seed),
                "--run-id",
                run_id,
                *smoke_flag,
            ],
            timings,
        )

        # 4. Section 3: Performance (E1-E4) & cross-module fault injection (E5)
        run_step(
            "4a. ifc-perf (E1-E4)",
            [
                bench_arg,
                "ifc-perf",
                "--out-dir",
                out_arg,
                "--config",
                perf_cfg,
                "--seed",
                str(args.seed),
                *smoke_flag,
            ],
            timings,
        )
        run_step(
            "4b. ifc-fault (E5 atomic fault injection)",
            [
                bench_arg,
                "ifc-fault",
                "--out",
                f"{out_arg}/ifc_fault_atomic.jsonl",
                "--config",
                perf_cfg,
                "--seed",
                str(args.seed),
                *smoke_flag,
            ],
            timings,
        )

        # 5. Section 5: Formal verification (TLA+) & differential state-machine verification
        run_step(
            "5a. formal_verify.py (TLA+)",
            [
                sys.executable,
                "bench/formal_verify.py",
                "--out",
                f"{out_arg}/formal_summary.json",
                *smoke_flag,
            ],
            timings,
        )
        run_step(
            "5b. diff-verify (3x10k differential model)",
            [
                bench_arg,
                "diff-verify",
                "--out",
                f"{out_arg}/diff_verify.jsonl",
                "--seeds",
                diff_seeds,
                "--steps",
                "10000",
                *smoke_flag,
            ],
            timings,
        )

        # 6. Section 4: Multi-agent collaborative workflow benchmark
        if args.seed != 17:
            gen_heldout = f"{out_arg}/tasks_seed{args.seed}.jsonl"
            gen_smoke = f"{out_arg}/tasks_smoke_seed{args.seed}.jsonl"
            run_step(
                f"6a. make_ifc_tasks.py (seed={args.seed})",
                [
                    sys.executable,
                    "bench/agents/make_ifc_tasks.py",
                    "--seed",
                    str(args.seed),
                    "--out",
                    gen_heldout,
                    "--smoke-out",
                    gen_smoke,
                ],
                timings,
            )
            tasks_file = gen_smoke if smoke else gen_heldout

        run_step(
            "6. run_ifc_agents.py (multi-agent workflows)",
            [
                sys.executable,
                "bench/agents/run_ifc_agents.py",
                "--tasks",
                tasks_file,
                "--out",
                f"{out_arg}/ifc_agents.jsonl",
                "--baselines",
                "B0,B1,B2a,B2d,B3",
                "--dbox-server",
                srv_arg,
                "--dbox-node",
                node_arg,
                "--dbox-bench",
                bench_arg,
                "--seed",
                str(args.seed),
            ],
            timings,
        )

        # 7. Independent oracle check & publication-grade rendering
        run_step(
            "7a. check_ifc.py --strict",
            [
                sys.executable,
                "bench/check_ifc.py",
                "--input",
                out_arg,
                "--strict",
                *smoke_flag,
            ],
            timings,
        )
        run_step(
            "7b. render_ifc.py --full",
            [
                sys.executable,
                "bench/render_ifc.py",
                "--input",
                out_arg,
                "--full",
            ],
            timings,
        )
    except subprocess.CalledProcessError as exc:
        print(
            f"[run_ifc.py] ERROR: step failed with exit code {exc.returncode}: {exc.cmd}",
            file=sys.stderr,
        )
        return exc.returncode or 1
    except Exception as exc:
        print(f"[run_ifc.py] ERROR: {exc}", file=sys.stderr)
        return 1

    total_elapsed = time.monotonic() - t_all
    log("Step timing summary:")
    for name, secs in timings:
        log(f"  {name:44s} {secs:7.2f}s")
    log(f"ALL STEPS PASSED (profile={args.profile}, seed={args.seed}, out={out_arg}, total={total_elapsed:.2f}s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

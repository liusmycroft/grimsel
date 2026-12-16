#!/usr/bin/env python3
"""Unified extended IFC & delegation benchmark orchestrator for Grimsel.

Pure Python 3 standard library implementation (zero third-party dependencies).
Usage:
  python3 bench/run_ifc_ext.py --profile smoke|offline --seed 17 --out runs/ifc-extended-seed17 [--skip-build]
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import time

BENCH_DIR = Path(__file__).resolve().parent
DBOX_ROOT = BENCH_DIR.parent
PARENT_ROOT = DBOX_ROOT.parent

SKIP_DIRS = {"target", "__pycache__", ".git", "node_modules"}
SKIP_SUFFIXES = {".pyc", ".pyo", ".redb", ".log"}
SKIP_NAMES = {".DS_Store"}

EXT_INPUT_FILES: tuple[str, ...] = (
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
)

EXT_OUTPUT_FILES: tuple[str, ...] = (
    "ext_checks.json",
    "PAPER_IFC_EXT_RESULTS.md",
    "ext_summary.csv",
    "fig_ext_b1_sweep_and_long_horizon.svg",
    "fig_ext_pep_direct_and_noisy.svg",
    "fig_ext_config_and_ablation.svg",
)


def log(msg: str) -> None:
    print(f"[run_ifc_ext.py] {msg}", flush=True)


def rel_or_abs(path: Path) -> str:
    resolved = path.resolve()
    try:
        return resolved.relative_to(DBOX_ROOT.resolve()).as_posix()
    except ValueError:
        return str(resolved)


def rel_or_basename(path: Path) -> str:
    resolved = path.resolve()
    try:
        return resolved.relative_to(DBOX_ROOT.resolve()).as_posix()
    except ValueError:
        return resolved.name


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


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def count_nonempty_lines(path: Path) -> int:
    count = 0
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                count += 1
    return count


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


def parse_crate_info(root: Path) -> dict[str, str]:
    info: dict[str, str] = {}
    ws_toml = root / "Cargo.toml"
    if ws_toml.is_file():
        txt = ws_toml.read_text(encoding="utf-8", errors="ignore")
        m_ver = re.search(r'(?ms)^\[workspace\.package\].*?^version\s*=\s*"([^"]+)"', txt)
        m_ed = re.search(r'(?ms)^\[workspace\.package\].*?^edition\s*=\s*"([^"]+)"', txt)
        m_rv = re.search(r'(?ms)^\[workspace\.package\].*?^rust-version\s*=\s*"([^"]+)"', txt)
        if m_ver:
            info["workspace_version"] = m_ver.group(1)
        if m_ed:
            info["edition"] = m_ed.group(1)
        if m_rv:
            info["rust_version"] = m_rv.group(1)
        for dep in ("dogwood-language", "dogwood-local-engine", "redb"):
            m_dep = re.search(rf'^{re.escape(dep)}\s*=\s*(?:\{{[^}}]*version\s*=\s*"([^"]+)"|"([^"]+)")', txt, re.M)
            if m_dep:
                info[dep] = m_dep.group(1) or m_dep.group(2)
    drv_toml = root / "bench" / "driver" / "Cargo.toml"
    if drv_toml.is_file():
        txt = drv_toml.read_text(encoding="utf-8", errors="ignore")
        m_ver = re.search(r'(?ms)^\[package\].*?^version\s*=\s*"([^"]+)"', txt)
        if m_ver:
            info["dbox_bench_version"] = m_ver.group(1)
    return info


def write_ext_manifest(
    *,
    out_dir: Path,
    profile: str,
    seed: int,
    run_id: str,
    skip_build: bool,
    timings: list[tuple[str, float]],
    total_elapsed: float,
    srv_bin: Path,
    node_bin: Path,
    bench_bin: Path,
) -> Path:
    inputs_summary: dict[str, dict[str, object]] = {}
    for fname in EXT_INPUT_FILES:
        p = out_dir / fname
        if p.is_file():
            inputs_summary[fname] = {
                "path": fname,
                "present": True,
                "rows": count_nonempty_lines(p),
                "bytes": p.stat().st_size,
                "sha256": sha256_file(p),
            }
        else:
            inputs_summary[fname] = {
                "path": fname,
                "present": False,
                "rows": 0,
                "bytes": 0,
                "sha256": None,
            }

    outputs_summary: dict[str, dict[str, object]] = {}
    for fname in EXT_OUTPUT_FILES:
        p = out_dir / fname
        if p.is_file():
            outputs_summary[fname] = {
                "path": fname,
                "present": True,
                "bytes": p.stat().st_size,
                "sha256": sha256_file(p),
            }
        else:
            outputs_summary[fname] = {
                "path": fname,
                "present": False,
                "bytes": 0,
                "sha256": None,
            }

    manifest = {
        "schema": "grimsel-ext-manifest-v1",
        "run_id": run_id,
        "profile": profile,
        "seed": seed,
        "skip_build": skip_build,
        "out_dir": rel_or_basename(out_dir),
        "created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source_sha256": compute_source_sha256(DBOX_ROOT),
        "git": {
            "repo_commit": capture_cmd(["git", "rev-parse", "--short", "HEAD"], cwd=DBOX_ROOT),
            "box_commit": capture_cmd(["git", "rev-parse", "--short", "HEAD"], cwd=PARENT_ROOT / "grimsel-box"),
            "dogwood_commit": f"crates.io:{parse_crate_info(DBOX_ROOT).get('dogwood-language', '1.2.0').lstrip('=')}",
        },
        "crates": parse_crate_info(DBOX_ROOT),
        "binaries": {
            "dbox_server": {
                "path": rel_or_basename(srv_bin),
                "sha256": sha256_file(srv_bin) if srv_bin.is_file() else None,
            },
            "dbox_node": {
                "path": rel_or_basename(node_bin),
                "sha256": sha256_file(node_bin) if node_bin.is_file() else None,
            },
            "dbox_bench": {
                "path": rel_or_basename(bench_bin),
                "sha256": sha256_file(bench_bin) if bench_bin.is_file() else None,
            },
        },
        "host": {
            "os": f"{platform.system()}-{platform.release()}",
            "arch": platform.machine(),
            "cpu": cpu_model(),
            "rustc_version": capture_cmd(["rustc", "--version"], cwd=DBOX_ROOT),
            "python_version": platform.python_version(),
        },
        "steps": [
            {"step": label, "elapsed_secs": round(secs, 3)}
            for label, secs in timings
        ],
        "total_elapsed_secs": round(total_elapsed, 3),
        "inputs_sha256": inputs_summary,
        "outputs_sha256": outputs_summary,
    }
    payload = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    forbidden = (
        os.sep + "Users" + os.sep,
        os.sep + "home" + os.sep,
        str(Path.home()),
    )
    if any(tok and tok in payload for tok in forbidden):
        raise RuntimeError("ext_manifest.json contains forbidden user home absolute path")
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "ext_manifest.json"
    path.write_text(payload, encoding="utf-8")
    return path


def run_step(
    label: str,
    cmd: list[str],
    timings: list[tuple[str, float]],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> None:
    log(f"START {label}: {' '.join(cmd)}")
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    t0 = time.monotonic()
    proc = subprocess.run(cmd, cwd=str(cwd or DBOX_ROOT), env=merged_env)
    elapsed = time.monotonic() - t0
    if proc.returncode != 0:
        log(f"FAIL  {label} (exit={proc.returncode}, elapsed={elapsed:.2f}s)")
        raise subprocess.CalledProcessError(proc.returncode, cmd)
    timings.append((label, elapsed))
    log(f"DONE  {label} (exit=0, elapsed={elapsed:.2f}s)")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="End-to-end extended IFC & delegation benchmark orchestrator."
    )
    ap.add_argument(
        "--profile",
        choices=["smoke", "offline"],
        required=True,
        help="Execution profile: fast smoke or full paper offline.",
    )
    ap.add_argument("--seed", type=int, default=17, help="Deterministic seed (default: 17).")
    ap.add_argument("--out", required=True, help="Output directory (e.g. runs/ifc-extended-seed17).")
    ap.add_argument(
        "--skip-build",
        action="store_true",
        help="Skip cargo release builds if binaries already exist.",
    )
    ap.add_argument(
        "--run-id",
        default=None,
        help="Optional run identifier (defaults to output directory name).",
    )
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.seed < 0:
        print(f"[run_ifc_ext.py] ERROR: --seed must be non-negative, got {args.seed}", file=sys.stderr)
        return 2

    smoke = args.profile == "smoke"
    out_dir = Path(args.out)
    if not out_dir.is_absolute():
        out_dir = (Path.cwd() / out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    run_id = args.run_id or out_dir.name
    out_arg = rel_or_abs(out_dir)

    main_target = Path(os.environ.get("CARGO_TARGET_DIR", str(DBOX_ROOT / "target")))
    driver_target = BENCH_DIR / "driver" / "target"
    srv_bin = main_target / "release" / "dbox-server"
    node_bin = main_target / "release" / "dbox-node"
    bench_bin = driver_target / "release" / "dbox-bench"

    smoke_flag = ["--smoke"] if smoke else []
    timings: list[tuple[str, float]] = []
    t_all = time.monotonic()

    try:
        # 1. Release build (unless --skip-build)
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
                raise FileNotFoundError(
                    f"required release binary not found ({label}): {rel_or_basename(path)}"
                )

        srv_arg = rel_or_abs(srv_bin)
        node_arg = rel_or_abs(node_bin)
        bench_arg = rel_or_abs(bench_bin)

        # 2. Extended security ablation split & config sensitivity
        run_step(
            "2. dbox-bench ifc-ext-suite",
            [
                bench_arg,
                "ifc-ext-suite",
                "--out",
                out_arg,
                "--seed",
                str(args.seed),
                "--run-id",
                run_id,
                *smoke_flag,
            ],
            timings,
        )

        # 3. Extended interleaved performance, direct-vs-PEP, and noisy-neighbor benchmarks
        run_step(
            "3. dbox-bench ifc-ext-perf",
            [
                bench_arg,
                "ifc-ext-perf",
                "--out",
                out_arg,
                "--seed",
                str(args.seed),
                "--run-id",
                run_id,
                *smoke_flag,
            ],
            timings,
        )

        # 4. Extended multi-agent workflows, latency interleaving, B1 sweep, long-horizon, sibling-FRR
        run_step(
            "4. bench/agents/run_ifc_ext.py --only all",
            [
                sys.executable,
                "bench/agents/run_ifc_ext.py",
                "--out",
                out_arg,
                "--seed",
                str(args.seed),
                "--run-id",
                run_id,
                "--only",
                "all",
                "--dbox-server",
                srv_arg,
                "--dbox-node",
                node_arg,
                "--dbox-bench",
                bench_arg,
                *smoke_flag,
            ],
            timings,
        )

        # 5. Independent strict oracle check
        run_step(
            "5. bench/check_ifc_ext.py --strict",
            [
                sys.executable,
                "bench/check_ifc_ext.py",
                "--in",
                out_arg,
                "--strict",
                "--seed",
                str(args.seed),
                *smoke_flag,
            ],
            timings,
        )

        # 6. Full report, CSV, and SVG rendering
        run_step(
            "6. bench/render_ifc_ext.py --full",
            [
                sys.executable,
                "bench/render_ifc_ext.py",
                "--in",
                out_arg,
                "--full",
                *smoke_flag,
            ],
            timings,
        )

        # 7. Write ext_manifest.json with step timings and 11-input SHA-256 digests
        t0 = time.monotonic()
        total_so_far = time.monotonic() - t_all
        manifest_path = write_ext_manifest(
            out_dir=out_dir,
            profile=args.profile,
            seed=args.seed,
            run_id=run_id,
            skip_build=args.skip_build,
            timings=timings,
            total_elapsed=total_so_far,
            srv_bin=srv_bin,
            node_bin=node_bin,
            bench_bin=bench_bin,
        )
        dt = time.monotonic() - t0
        timings.append(("7. write ext_manifest.json", dt))
        log(f"DONE  7. write ext_manifest.json -> {rel_or_basename(manifest_path)} (elapsed={dt:.2f}s)")
    except subprocess.CalledProcessError as exc:
        print(
            f"[run_ifc_ext.py] ERROR: step failed with exit code {exc.returncode}: {exc.cmd}",
            file=sys.stderr,
        )
        return exc.returncode or 1
    except Exception as exc:
        print(f"[run_ifc_ext.py] ERROR: {exc}", file=sys.stderr)
        return 1

    total_elapsed = time.monotonic() - t_all
    log("Step timing summary:")
    for name, secs in timings:
        log(f"  {name:44s} {secs:7.2f}s")
    log(
        f"ALL STEPS PASSED (profile={args.profile}, seed={args.seed}, "
        f"out={rel_or_basename(out_dir)}, total={total_elapsed:.2f}s)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

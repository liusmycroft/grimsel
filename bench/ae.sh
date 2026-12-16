#!/usr/bin/env bash
# Artifact Evaluation (AE) reproduction entrypoint for Grimsel.
#
# Entrypoints:
#   bash bench/ae.sh smoke  --seed 17 [--out runs/smoke-17]
#   bash bench/ae.sh paper  --seed 17 --profile offline  [--out runs/core-eval-seed17]
#   bash bench/ae.sh paper  --seed 17 --profile lan-live [--out runs/lan-17]
#   bash bench/ae.sh render --input runs/<id> [--full | --allow-partial]

set -euo pipefail

BENCH_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DBOX_ROOT="$(cd "${BENCH_DIR}/.." && pwd)"
PARENT_ROOT="$(cd "${DBOX_ROOT}/.." && pwd)"

usage() {
  cat <<'EOF'
Usage:
  bash bench/ae.sh smoke  [--seed 17] [--out runs/smoke-17]
  bash bench/ae.sh paper  [--seed 17] [--profile offline|lan-live] [--out runs/<id>]
  bash bench/ae.sh render --input runs/<id> [--full | --allow-partial]

Environment for --profile lan-live:
  Either set DBOX_LAN_CONFIG=/path/to/lan.json, or set:
    DBOX_PDP_HOST (or DBOX_PDP_URL)  Remote PDP address/URL
    DBOX_PEP_HOSTS                   Comma-separated PEP host list
  Optional TLS/mTLS paths:
    DBOX_TLS_CA, DBOX_TLS_CERT, DBOX_TLS_KEY
  Optional live LLM settings:
    DBOX_LLM_BASE_URL, DBOX_LLM_MODEL, DBOX_LLM_API_KEY (or OPENAI_API_KEY / ANTHROPIC_API_KEY)
EOF
}

die() {
  echo "[ae.sh] ERROR: $*" >&2
  exit 2
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "Required command not found in PATH: $1"
}

resolve_path() {
  local p="$1"
  if [[ "$p" = /* ]]; then
    printf '%s\n' "$p"
  else
    printf '%s/%s\n' "$DBOX_ROOT" "$p"
  fi
}

check_lan_live_env() {
  local has_cfg=0
  local has_hosts=0

  if [[ -n "${DBOX_LAN_CONFIG:-}" ]]; then
    [[ -f "${DBOX_LAN_CONFIG}" ]] || die "DBOX_LAN_CONFIG file not found: ${DBOX_LAN_CONFIG}"
    has_cfg=1
  fi
  if [[ ( -n "${DBOX_PDP_HOST:-}" || -n "${DBOX_PDP_URL:-}" ) && -n "${DBOX_PEP_HOSTS:-}" ]]; then
    has_hosts=1
  fi

  if [[ $has_cfg -eq 0 && $has_hosts -eq 0 ]]; then
    cat >&2 <<'EOF'
[ae.sh] ERROR: --profile lan-live requires remote host/cluster configuration.

Set either:
  export DBOX_LAN_CONFIG=/path/to/lan-cluster.json
or both PDP and PEP endpoints:
  export DBOX_PDP_HOST=10.0.0.10:8080          # or DBOX_PDP_URL=https://pdp.lan:8443
  export DBOX_PEP_HOSTS=10.0.0.11,10.0.0.12

Optional TLS/mTLS files:
  export DBOX_TLS_CA=/path/to/ca.pem
  export DBOX_TLS_CERT=/path/to/client.pem
  export DBOX_TLS_KEY=/path/to/client.key

Optional live LLM credentials (if running live agent closed-loop):
  export DBOX_LLM_MODEL=gpt-4o-mini
  export DBOX_LLM_API_KEY=...                  # or OPENAI_API_KEY / ANTHROPIC_API_KEY

For single-host offline reproduction without remote hosts or LLM keys, run:
  bash bench/ae.sh paper --seed 17 --profile offline
EOF
    exit 2
  fi

  local var path
  for var in DBOX_TLS_CA DBOX_TLS_CERT DBOX_TLS_KEY; do
    path="${!var:-}"
    if [[ -n "$path" && ! -f "$path" ]]; then
      die "${var} points to non-existent file: ${path}"
    fi
  done
}

write_manifest() {
  local mode="$1"
  local profile="$2"
  local seed="$3"
  local out_dir="$4"

  python3 - "$DBOX_ROOT" "$PARENT_ROOT" "$mode" "$profile" "$seed" "$out_dir" <<'PY'
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

dbox_root = Path(sys.argv[1])
parent_root = Path(sys.argv[2])
mode, profile, seed_str, out_dir_str = sys.argv[3:7]
out_dir = Path(out_dir_str)

def run_cmd(cmd, cwd=None):
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=10, check=True)
        return p.stdout.strip()
    except Exception:
        return "unavailable"

def sha256_file(path: Path):
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def source_digest(root: Path) -> str:
    h = hashlib.sha256()
    candidates = []
    for name in ("Cargo.toml", "Cargo.lock"):
        p = root / name
        if p.is_file():
            candidates.append(p)
    crates_dir = root / "crates"
    if crates_dir.is_dir():
        for p in sorted(crates_dir.rglob("*")):
            if p.is_file() and (p.suffix == ".rs" or p.name == "Cargo.toml"):
                candidates.append(p)
    for p in sorted(set(candidates)):
        rel = p.relative_to(root).as_posix().encode("utf-8")
        h.update(rel + b"\0")
        h.update(p.read_bytes())
        h.update(b"\0")
    return h.hexdigest()

def cpu_model() -> str:
    sys_name = platform.system()
    if sys_name == "Darwin":
        out = run_cmd(["sysctl", "-n", "machdep.cpu.brand_string"])
        if out != "unavailable":
            return out
    elif sys_name == "Linux":
        cpuinfo = Path("/proc/cpuinfo")
        if cpuinfo.is_file():
            for line in cpuinfo.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.lower().startswith("model name"):
                    return line.split(":", 1)[1].strip()
    return platform.processor() or "unknown"

def rel_to_dbox_root(path_val):
    if not path_val:
        return None
    p = Path(path_val).resolve()
    try:
        return p.relative_to(dbox_root.resolve()).as_posix()
    except ValueError:
        return p.name

def dogwood_crate_version(root: Path) -> str:
    cargo_toml = root / "Cargo.toml"
    if cargo_toml.is_file():
        import re
        m = re.search(r'^dogwood-language\s*=\s*\{[^}]*version\s*=\s*"=?([^"]+)"', cargo_toml.read_text(encoding="utf-8", errors="ignore"), re.M)
        if m:
            return f"crates.io:{m.group(1)}"
    return "unavailable"

manifest = {
    "schema_version": 1,
    "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "mode": mode,
    "profile": profile,
    "seed": int(seed_str),
    "out_dir": rel_to_dbox_root(out_dir),
    "source_sha256": source_digest(dbox_root),
    "cargo_lock_sha256": sha256_file(dbox_root / "Cargo.lock"),
    "upstream": {
        "box_commit": run_cmd(["git", "rev-parse", "--short", "HEAD"], cwd=parent_root / "grimsel-box"),
        "box_commit_full": run_cmd(["git", "rev-parse", "HEAD"], cwd=parent_root / "grimsel-box"),
        "dogwood_commit": dogwood_crate_version(dbox_root),
        "dogwood_commit_full": dogwood_crate_version(dbox_root),
    },
    "toolchain": {
        "rustc": run_cmd(["rustc", "--version"]),
        "cargo": run_cmd(["cargo", "--version"]),
        "python3": platform.python_version(),
    },
    "system": {
        "os": platform.system(),
        "os_release": platform.release(),
        "platform": platform.platform(),
        "arch": platform.machine(),
        "cpu_count": os.cpu_count(),
        "cpu_model": cpu_model(),
    },
}

if profile == "lan-live":
    manifest["lan_live_config"] = {
        "lan_config_file": rel_to_dbox_root(os.environ.get("DBOX_LAN_CONFIG")),
        "pdp_host": os.environ.get("DBOX_PDP_HOST") or os.environ.get("DBOX_PDP_URL"),
        "pep_hosts": os.environ.get("DBOX_PEP_HOSTS"),
        "tls_enabled": bool(os.environ.get("DBOX_TLS_CA") or os.environ.get("DBOX_TLS_CERT")),
        "llm_model": os.environ.get("DBOX_LLM_MODEL"),
    }

out_dir.mkdir(parents=True, exist_ok=True)
(out_dir / "manifest.json").write_text(
    json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
)
PY
}

[[ $# -ge 1 ]] || { usage; exit 2; }
SUBCMD="$1"
shift

case "$SUBCMD" in
  -h|--help|help)
    usage
    exit 0
    ;;
  smoke|paper)
    require_cmd python3
    SEED="17"
    PROFILE=""
    OUT_ARG=""
    [[ "$SUBCMD" == "paper" ]] && PROFILE="offline" || PROFILE="smoke"

    while [[ $# -gt 0 ]]; do
      case "$1" in
        --seed)
          [[ $# -ge 2 ]] || die "--seed requires a value"
          SEED="$2"
          shift 2
          ;;
        --profile)
          [[ $# -ge 2 ]] || die "--profile requires a value"
          [[ "$SUBCMD" == "paper" ]] || die "--profile is only valid for 'paper'"
          PROFILE="$2"
          shift 2
          ;;
        --out)
          [[ $# -ge 2 ]] || die "--out requires a value"
          OUT_ARG="$2"
          shift 2
          ;;
        -h|--help)
          usage
          exit 0
          ;;
        *)
          die "Unknown option for '${SUBCMD}': $1"
          ;;
      esac
    done

    [[ "$SEED" =~ ^[0-9]+$ ]] || die "--seed must be a non-negative integer, got: $SEED"
    if [[ "$SUBCMD" == "paper" ]]; then
      case "$PROFILE" in
        offline|lan-live) ;;
        *) die "Invalid --profile '${PROFILE}' (expected 'offline' or 'lan-live')" ;;
      esac
      if [[ "$PROFILE" == "lan-live" ]]; then
        check_lan_live_env
      fi
    fi

    if [[ -z "$OUT_ARG" ]]; then
      if [[ "$SUBCMD" == "smoke" ]]; then
        OUT_ARG="runs/smoke-${SEED}"
      elif [[ "$PROFILE" == "lan-live" ]]; then
        OUT_ARG="runs/lan-${SEED}"
      else
        OUT_ARG="runs/paper-${SEED}"
      fi
    fi
    OUT_DIR="$(resolve_path "$OUT_ARG")"
    mkdir -p "$OUT_DIR"

    on_exit() {
      local rc=$?
      if [[ $rc -ne 0 ]]; then
        echo "[ae.sh] FAILED (exit ${rc}). Preserved run directory: ${OUT_DIR}" >&2
      fi
    }
    trap on_exit EXIT

    echo "[ae.sh] Mode=${SUBCMD} Profile=${PROFILE} Seed=${SEED} Out=${OUT_DIR}"
    write_manifest "$SUBCMD" "$PROFILE" "$SEED" "$OUT_DIR"
    echo "[ae.sh] Wrote ${OUT_DIR}/manifest.json"

    [[ -f "${BENCH_DIR}/run.py" ]] || die "Benchmark driver missing: ${BENCH_DIR}/run.py"

    echo "[ae.sh] Step 1/3: Running benchmark driver (bench/run.py)..."
    if [[ "$SUBCMD" == "smoke" ]]; then
      python3 "${BENCH_DIR}/run.py" smoke --seed "$SEED" --out "$OUT_DIR"
    else
      python3 "${BENCH_DIR}/run.py" paper --seed "$SEED" --profile "$PROFILE" --out "$OUT_DIR"
    fi

    echo "[ae.sh] Step 2/3: Running independent security oracle (bench/check.py --strict)..."
    python3 "${BENCH_DIR}/check.py" --input "$OUT_DIR" --strict

    echo "[ae.sh] Step 3/3: Rendering tables, CSV, SVG figures & PAPER_RESULTS.md..."
    if [[ "$SUBCMD" == "paper" ]]; then
      python3 "${BENCH_DIR}/render.py" --input "$OUT_DIR" --full
    else
      python3 "${BENCH_DIR}/render.py" --input "$OUT_DIR"
    fi

    trap - EXIT
    echo "[ae.sh] SUCCESS. Artifacts written to: ${OUT_DIR}"
    echo "[ae.sh] Report: ${OUT_DIR}/PAPER_RESULTS.md"
    ;;

  render)
    require_cmd python3
    INPUT_ARG=""
    RENDER_FLAGS=()
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --input)
          [[ $# -ge 2 ]] || die "--input requires a directory path"
          INPUT_ARG="$2"
          shift 2
          ;;
        --full|--allow-partial)
          RENDER_FLAGS+=("$1")
          shift
          ;;
        -h|--help)
          usage
          exit 0
          ;;
        *)
          die "Unknown option for 'render': $1"
          ;;
      esac
    done

    [[ -n "$INPUT_ARG" ]] || die "render requires --input runs/<id>"
    INPUT_DIR="$(resolve_path "$INPUT_ARG")"
    [[ -d "$INPUT_DIR" ]] || die "Input directory does not exist: ${INPUT_DIR}"

    if [[ ! -f "${INPUT_DIR}/checks.json" && -f "${INPUT_DIR}/effects.jsonl" ]]; then
      echo "[ae.sh] checks.json not found; running bench/check.py..."
      python3 "${BENCH_DIR}/check.py" --input "$INPUT_DIR"
    fi

    echo "[ae.sh] Rendering artifacts from ${INPUT_DIR}..."
    python3 "${BENCH_DIR}/render.py" --input "$INPUT_DIR" ${RENDER_FLAGS[@]+"${RENDER_FLAGS[@]}"}
    echo "[ae.sh] SUCCESS. Report: ${INPUT_DIR}/PAPER_RESULTS.md"
    ;;

  *)
    echo "[ae.sh] ERROR: Unknown subcommand: ${SUBCMD}" >&2
    usage
    exit 2
    ;;
esac

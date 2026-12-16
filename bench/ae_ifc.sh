#!/usr/bin/env bash
# Artifact Evaluation (AE) reproduction entrypoint for Grimsel IFC & multi-hop delegation.
#
# Usage:
#   bash bench/ae_ifc.sh smoke [--seed 17] [--out runs/smoke-ifc-17] [--skip-build]
#   bash bench/ae_ifc.sh paper [--seed 17] [--profile offline] [--out runs/ifc-eval-seed17] [--skip-build]

set -euo pipefail

CALLER_PWD="$(pwd)"
BENCH_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DBOX_ROOT="$(cd "${BENCH_DIR}/.." && pwd)"

usage() {
  cat <<'EOF'
Usage:
  bash bench/ae_ifc.sh smoke [--seed 17] [--out runs/smoke-ifc-17] [--skip-build]
  bash bench/ae_ifc.sh paper [--seed 17] [--profile offline] [--out runs/ifc-eval-seed17] [--skip-build]
EOF
}

die() {
  echo "[ae_ifc.sh] ERROR: $*" >&2
  exit 2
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
    command -v python3 >/dev/null 2>&1 || die "python3 not found in PATH"
    SEED="17"
    PROFILE="offline"
    [[ "$SUBCMD" == "smoke" ]] && PROFILE="smoke"
    OUT_ARG=""
    EXTRA_ARGS=()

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
          [[ $# -ge 2 && -n "$2" ]] || die "--out requires a non-empty value"
          OUT_ARG="$2"
          shift 2
          ;;
        --skip-build)
          EXTRA_ARGS+=("--skip-build")
          shift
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
    if [[ "$SUBCMD" == "paper" && "$PROFILE" != "offline" ]]; then
      die "Unsupported --profile '${PROFILE}' (expected 'offline')"
    fi

    if [[ -z "$OUT_ARG" ]]; then
      if [[ "$SUBCMD" == "smoke" ]]; then
        OUT_ARG="runs/smoke-ifc-${SEED}"
      else
        OUT_ARG="runs/paper-ifc-seed${SEED}"
      fi
    elif [[ "$OUT_ARG" != /* ]]; then
      OUT_ARG="$(python3 -c 'from pathlib import Path; import sys; print((Path(sys.argv[1]) / sys.argv[2]).resolve())' "$CALLER_PWD" "$OUT_ARG")"
    fi

    cd "$DBOX_ROOT"
    exec python3 bench/run_ifc.py \
      --profile "$PROFILE" \
      --seed "$SEED" \
      --out "$OUT_ARG" \
      ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}
    ;;
  *)
    die "Unknown subcommand: ${SUBCMD}"
    ;;
esac

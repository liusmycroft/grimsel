# Local Baseline Adapter (`bench/local-baseline`)

English | [简体中文](README_zh.md)

This standalone Cargo workspace wraps `strands-box-policy` from sibling `../../../grimsel-box/crates/policy` running upstream **Dogwood** (`=1.2.0`) in local single-box mode. It generates the local baseline (`L`) latency and security comparison traces used by `bench/check.py` and `bench/render.py`.

## Build & Run

Run from `bench/local-baseline/`:

```bash
export CARGO_TARGET_DIR="$PWD/target"
cargo +1.98.1 test --locked
cargo +1.98.1 build --release --locked

# Measure local per-call microbenchmark latency
target/release/dbox-local-baseline bench-micro --samples 100 --warmup 20 \
  --db-dir target/micro-db > target/micro.jsonl

# Run local-mode security comparison scenarios (no external commands or network I/O)
target/release/dbox-local-baseline security-eval --out target/effects.jsonl
```

Merge the resulting `L` rows with the corresponding run outputs from `bench/ae.sh` before running `python3 bench/check.py --input runs/<id> --strict`.

# 本地基线适配器（`bench/local-baseline`）

[English](README.md) | 简体中文

本独立 Cargo 工作区封装同级 `../../../grimsel-box/crates/policy` 中的 `strands-box-policy`，以本地单盒模式运行上游官方 **Dogwood**（`=1.2.0`），用于生成 `bench/check.py` 与 `bench/render.py` 所需的本地基线（`L`）延迟与安全对照轨迹。

## 构建与运行

在 `bench/local-baseline/` 目录下执行：

```bash
export CARGO_TARGET_DIR="$PWD/target"
cargo +1.98.1 test --locked
cargo +1.98.1 build --release --locked

# 采集本地单次裁决与记录微基准延迟
target/release/dbox-local-baseline bench-micro --samples 100 --warmup 20 \
  --db-dir target/micro-db > target/micro.jsonl

# 运行本地模式安全对照场景（不执行外部命令或网络 I/O）
target/release/dbox-local-baseline security-eval --out target/effects.jsonl
```

将生成的 `L` 基线行与 `bench/ae.sh` 同轮输出合并后，即可运行 `python3 bench/check.py --input runs/<id> --strict` 进行全表核验。

# Grimsel 基准测试与复现套件（`bench/`）

[English](README.md) | 简体中文

本目录提供 **Grimsel** 的可复现评测、独立安全判分与图表渲染套件，基于 Python 3 标准库（零第三方 `pip` 依赖）与 Rust 基准驱动构建，用于对比 Grimsel 与本地及上游官方 **Dogwood**（`=1.2.0`）基线。

## 前置条件

- **Python 3.10+**（仅使用标准库）
- **Rust 工具链**（`cargo +1.98.1` / `rustc 1.98.1`）以及同级目录 `../grimsel-box`
- **可选跨机 LAN / 真实模型配置**（仅 `--profile lan-live` 需要）：
  - 设置 `DBOX_LAN_CONFIG=/path/to/lan-cluster.json`，或设置 `DBOX_PDP_HOST`（或 `DBOX_PDP_URL`）与 `DBOX_PEP_HOSTS`
  - 可选 TLS/mTLS：`DBOX_TLS_CA`、`DBOX_TLS_CERT`、`DBOX_TLS_KEY`
  - 可选真实模型：`DBOX_LLM_BASE_URL`、`DBOX_LLM_MODEL`、`DBOX_LLM_API_KEY`（或 `OPENAI_API_KEY` / `ANTHROPIC_API_KEY`）

## 运行评测

以下命令均在 `grimsel/` 仓库根目录执行：

### 核心控制面套件（`bench/ae.sh`）

```bash
# 快速冒烟检查
bash bench/ae.sh smoke --seed 17 --out runs/smoke-17

# 完整离线评测 + 严格判分 + 图表与报告渲染
bash bench/ae.sh paper --seed 17 --profile offline --out runs/core-eval-seed17

# 跨机 LAN 与真实模型闭环评测（需先配置上述环境变量）
bash bench/ae.sh paper --seed 17 --profile lan-live --out runs/lan-17

# 基于已保存的原始数据重新判分并渲染图表与报告
bash bench/ae.sh render --input runs/core-eval-seed17
```

单独运行判分器或渲染器：

```bash
python3 bench/check.py --input runs/<id> --strict
python3 bench/render.py --input runs/<id> --full
```

### 多跳委托与跨 Agent IFC 套件（`bench/ae_ifc.sh`）

```bash
# 快速 IFC 冒烟检查
bash bench/ae_ifc.sh smoke --seed 17 --out runs/smoke-ifc-17

# 完整离线多跳委托与 IFC 评测
bash bench/ae_ifc.sh paper --seed 17 --profile offline --out runs/ifc-eval-seed17
```

扩展 IFC 评测与独立校验/渲染：

```bash
python3 bench/run_ifc_ext.py --seed 17 --out runs/ifc-extended-seed17
python3 bench/check_ifc.py --input runs/ifc-eval-seed17 --strict
python3 bench/render_ifc.py --input runs/ifc-eval-seed17
```

本地单机基线适配器（基于 `strands-box-policy` 与上游 Dogwood 1.2.0）说明见 [local-baseline/README_zh.md](local-baseline/README_zh.md)。

## 输出产物（`runs/<id>/`）

每次评测会在 `runs/<id>/` 下生成完整的可复现产物：

- `manifest.json`：`grimsel` 源码摘要、`grimsel-box` Git commit、上游官方 `dogwood` crate 锁定版本、工具链/系统信息、`seed` 与 `profile`。
- `*.jsonl`：场景决策、微基准延迟、并发吞吐、恢复、故障注入与工作流原始数据。
- `checks.json` 与 `summary.csv`：独立安全判分结果与汇总指标。
- `tables/` 与 `figures/`：渲染生成的 Markdown / LaTeX 表格及矢量 SVG 图表。
- `PAPER_*RESULTS.md`：包含核心结论与复现命令的汇总报告。

#!/usr/bin/env bash
# 端到端演示：跨 Agent 风险联动 + 策略热更新 + 统一事件查询。
# 流程：构建 → 启动 dbox-server（加载 cross_agent_risk.dw）
#   → Agent B 执行允许命令（成功）
#   → Agent A 读取 ~/proj/.env（被拒，风险事件落入共享分片历史）
#   → Agent B 再次执行命令（被跨 Agent 时序规则拦截）
#   → dbox-node policy push 热更新为 shared_egress_budget.dw
#   → dbox-node events / GET /v1/events 查询跨 Agent 统一事件流。
# 用法：bash examples/demo.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

PORT="${DBOX_DEMO_PORT:-8080}"
PDP="http://127.0.0.1:${PORT}"
BIN="$ROOT/target/debug"
SERVER_PID=""

TMP="$(mktemp -d /tmp/dbox-demo.XXXXXX)"
cleanup() {
  if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

# 模拟 Agent 的 home：--home 指向它后，$DEMO_HOME/proj/.env 规整为 ~/proj/.env
DEMO_HOME="$TMP/home"
mkdir -p "$DEMO_HOME/proj"
printf 'DEMO_SECRET=not-a-real-credential\n' > "$DEMO_HOME/proj/.env"

step() { printf '\n==> %s\n' "$*"; }

# 预期被拒：命令必须以非零退出，否则演示失败
expect_deny() {
  local label="$1"; shift
  if "$@" > "$TMP/out.log" 2> "$TMP/err.log"; then
    echo "FAIL: $label 未被拒绝"; cat "$TMP/out.log"; exit 1
  fi
  echo "OK: $label 被拒绝（stderr 摘要）："
  tail -n 3 "$TMP/err.log" || true
}

step "1/7 构建 dbox-server 与 dbox-node"
if [[ -n "${CARGO:-}" ]]; then
  # shellcheck disable=SC2206
  CARGO_CMD=(${CARGO})
elif command -v rustup >/dev/null 2>&1 && rustup toolchain list 2>/dev/null | grep -q '^1\.98\.1'; then
  CARGO_CMD=(cargo +1.98.1)
else
  CARGO_CMD=(cargo)
fi
"${CARGO_CMD[@]}" build -p dbox-server -p dbox-node

step "2/7 启动集中式 PDP（加载 examples/cross_agent_risk.dw）"
"$BIN/dbox-server" \
  --listen "127.0.0.1:${PORT}" \
  --db "$TMP/dbox-pdp.redb" \
  --policy "$ROOT/examples/cross_agent_risk.dw" \
  --retention-secs 3600 &
SERVER_PID=$!
for _ in $(seq 1 50); do
  sleep 0.2
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "FAIL: dbox-server 提前退出（端口 ${PORT} 可能已被占用）"
    exit 1
  fi
  if curl -sf "$PDP/v1/health" > /dev/null 2>&1; then break; fi
done
kill -0 "$SERVER_PID" 2>/dev/null || { echo "FAIL: dbox-server 提前退出（端口 ${PORT} 可能已被占用）"; exit 1; }
curl -sf "$PDP/v1/health" > /dev/null || { echo "FAIL: PDP 未就绪"; exit 1; }
echo "OK: PDP 就绪 ($PDP)"

step "3/7 Agent B 执行允许命令（预期成功）"
"$BIN/dbox-node" shell \
  --pdp "$PDP" \
  --agent-id agent-b \
  --home "$DEMO_HOME" \
  --bind "$DEMO_HOME/proj:$DEMO_HOME/proj" \
  --cmd "echo before"

step "4/7 Agent A 读取 ~/proj/.env（预期被 no_env 拒绝，风险事件入历史）"
expect_deny "Agent A 读取 .env" \
  "$BIN/dbox-node" shell \
    --pdp "$PDP" \
    --agent-id agent-a \
    --home "$DEMO_HOME" \
    --bind "$DEMO_HOME/proj:$DEMO_HOME/proj" \
    --cmd "cat $DEMO_HOME/proj/.env"

step "5/7 Agent B 再次执行命令（预期被 cross_agent_risk 跨 Agent 时序规则拦截）"
expect_deny "Agent B 后续 shell:exec" \
  "$BIN/dbox-node" shell \
    --pdp "$PDP" \
    --agent-id agent-b \
    --home "$DEMO_HOME" \
    --bind "$DEMO_HOME/proj:$DEMO_HOME/proj" \
    --cmd "echo after"

step "6/7 热更新策略为共享出口字节预算（回顾式生效，generation 递增）"
"$BIN/dbox-node" policy push --pdp "$PDP" --file "$ROOT/examples/shared_egress_budget.dw"
"$BIN/dbox-node" policy get --pdp "$PDP"
# 等价的 HTTP 直调方式（需要 jq）：
#   curl -sS -X PUT "$PDP/v1/policies" -H 'content-type: application/json' \
#     -d "$(jq -Rs '{source: .}' examples/shared_egress_budget.dw)"
# 注意：新策略集不含 shell:exec permit，此后 shell 命令按默认拒绝。

step "7/7 查询跨 Agent 统一收集的事件流"
"$BIN/dbox-node" events --pdp "$PDP" --workspace-id default --limit 50
echo "--- 仅看 Agent A 的 fs:read 风险事件（HTTP 直调）---"
curl -sS "$PDP/v1/events?workspace_id=default&agent_id=agent-a&action=fs:read&limit=10"
echo

printf '\n演示完成：临时目录与后台 PDP 已由 trap 自动清理。\n'

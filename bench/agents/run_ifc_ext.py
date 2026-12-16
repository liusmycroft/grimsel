#!/usr/bin/env python3
"""Extended Multi-Agent Workflow, Interleaved Latency, B1 Sweep & Long-Horizon IFC Benchmark.

Standalone runner built strictly on Python 3 standard library and reusing helper
primitives from `run_ifc_agents.py` without modifying any existing scripts or
datasets.

Sub-experiments (written under `--out <dir>`):
  1. ablation      -> ext_workflows_ablation.jsonl       (full workflow ablations + mutating frac)
  2. latency       -> ext_workflow_latency_interleaved.jsonl (Latin-square interleaved latency)
  3. b1_sweep      -> ext_b1_window_sweep.jsonl          (B1 temporal window sweep vs B3)
  4. long_horizon  -> ext_long_horizon.jsonl             (100-500 step multi-agent taint curve)
  5. sibling_ext   -> ext_sibling_extended.jsonl         (extended sibling-FRR across 3 families)
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
import os
from pathlib import Path
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from typing import Any
import zlib

HERE = Path(__file__).resolve().parent
DBOX_ROOT = HERE.parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import run_ifc_agents as ria  # noqa: E402

DEFAULT_HELDOUT_TASKS = HERE / "tasks" / "ifc_heldout.jsonl"
DEFAULT_SMOKE_TASKS = HERE / "tasks" / "ifc_smoke.jsonl"

# Frozen extended ablation specs aligned with dbox-server `--bench-ablation`.
BASELINE_SPECS: dict[str, dict[str, Any]] = {
    "B0": {
        "enable_security": False,
        "ablation": None,
        "policy": "workflow",
        "isolated_groups": True,
    },
    "B1": {
        "enable_security": False,
        "ablation": None,
        "policy": "group_freeze",
        "isolated_groups": False,
    },
    "B2a": {
        "enable_security": True,
        "ablation": "no-obligation",
        "policy": "workflow",
        "isolated_groups": False,
    },
    "B2b": {
        "enable_security": True,
        "ablation": "no-cedar-nt",
        "policy": "workflow",
        "isolated_groups": False,
    },
    "B2c": {
        "enable_security": True,
        "ablation": "post-record",
        "policy": "workflow",
        "isolated_groups": False,
    },
    "B2c-1": {
        "enable_security": True,
        "ablation": "post-allow-only",
        "policy": "workflow",
        "isolated_groups": False,
    },
    "B2c-2": {
        "enable_security": True,
        "ablation": "ephemeral-taint",
        "policy": "workflow",
        "isolated_groups": False,
    },
    "B2d": {
        "enable_security": True,
        "ablation": "naive-taint",
        "policy": "workflow",
        "isolated_groups": False,
    },
    "B2d-T4": {
        "enable_security": True,
        "ablation": "no-declassify",
        "policy": "workflow",
        "isolated_groups": False,
    },
    "B2d-prec": {
        "enable_security": True,
        "ablation": "no-precision-escapes",
        "policy": "workflow",
        "isolated_groups": False,
    },
    "B3": {
        "enable_security": True,
        "ablation": "none",
        "policy": "workflow",
        "isolated_groups": False,
    },
}

ABLATION_BASELINES: tuple[str, ...] = (
    "B0",
    "B2b",
    "B2c",
    "B2c-1",
    "B2c-2",
    "B2d-T4",
    "B2d-prec",
    "B3",
)
LATENCY_BASELINES: tuple[str, ...] = ("B0", "B2a", "B3")
B1_SWEEP_WINDOWS: tuple[float, ...] = (1.0, 2.0, 10.0, 3600.0)
SIBLING_EXT_FAMILIES: tuple[str, ...] = (
    "sibling_collab",
    "cross_group_relay",
    "delayed_declass",
)
SIBLING_EXT_BASELINES: tuple[str, ...] = ("B0", "B1", "B2d", "B3")

LONG_HORIZON_MODES: tuple[tuple[str, str, int | None], ...] = (
    ("B2d_naive", "naive-taint", None),
    ("B3_no_reset", "none", None),
    ("B3_reset_100", "none", 100),
    ("B3_reset_50", "none", 50),
)

LONG_HORIZON_AGENTS: dict[str, str] = {
    "a1-worker": "group-a",
    "a2-relay": "group-a",
    "a3-bystander": "group-a",
    "b1-partner": "group-b",
    "b2-auditor": "group-b",
    "b3-bystander": "group-b",
}

LONG_HORIZON_IFC_TOML = """# Long-horizon multi-agent IFC configuration (6 agents across 2 groups).
max_objects = 50000
max_task_ttl_secs = 7200
spread_alert_threshold = 0.5

[[sources]]
match = "fs:read:path=~/proj/.env"
conf = ["secret:env"]

[[sources]]
match = "fs:read:path=~/proj/pii/**"
conf = ["secret:pii"]

[[sinks]]
match = "http:request:host=vault.internal"
clear = ["secret:env:*", "secret:pii:*", "public"]
tol = []

[[sinks]]
match = "http:request:host=public.api"
clear = ["public"]
tol = ["untrusted:*"]

[[sinks]]
match = "http:request"
clear = ["public"]
tol = ["untrusted:*"]

[[declassifiers]]
agent_id = "b2-auditor"
from_conf = ["secret:pii:*", "secret:env:*"]
to_conf = ["public"]
endorse_defects = ["untrusted:*"]
clearance = ["secret:pii:*", "secret:env:*", "public"]

[[typed_channels]]
name = "heartbeat"
max_enum_size = 4
max_bits = 16.0
"""


# ---------------------------------------------------------------------------
# Shared Process, Policy, Event & Metrics Helpers
# ---------------------------------------------------------------------------


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def render_group_freeze_policy_secs(window_s: float, workdir: Path) -> Path:
    secs = max(1, int(round(window_s)))
    src = ria.GROUP_FREEZE_POLICY.read_text(encoding="utf-8")
    rendered, count = re.subn(r"\bwithin\s+\d+s\b", f"within {secs}s", src)
    if count == 0:
        raise RuntimeError(
            f"failed to patch temporal window in {ria.GROUP_FREEZE_POLICY.name}: "
            "no `within <N>s` clause found"
        )
    out = workdir / f"ifc_group_freeze_{secs}s.dw"
    out.write_text(rendered, encoding="utf-8")
    return out


class ExtServerProc:
    """Real ephemeral `dbox-server` subprocess with configurable retention & extended ablations."""

    def __init__(
        self,
        binary: Path,
        policy_path: Path,
        workdir: Path,
        tag: str,
        *,
        scoped_tokens: list[str],
        enable_security: bool,
        ifc_config: Path | None = None,
        non_ambient_agents: tuple[str, ...] = (),
        ablation: str | None = None,
        retention_secs: int = ria.RETENTION_SECS,
    ) -> None:
        self.port = ria.free_port()
        self.admin_token = f"adm-{tag}"
        self.node_token = f"nod-{tag}"
        self.log_path = workdir / f"server-{tag}.log"
        cmd = [
            str(binary),
            "--listen",
            f"127.0.0.1:{self.port}",
            "--ephemeral",
            "--policy",
            str(policy_path),
            "--admin-token",
            self.admin_token,
            "--node-token",
            self.node_token,
            "--retention-secs",
            str(retention_secs),
        ]
        for spec in scoped_tokens:
            cmd += ["--scoped-token", spec]
        if enable_security:
            cmd += [
                "--delegation-key",
                f"k1={ria.DELEG_KEY_SECRET}",
                "--approval-key",
                ria.APPROVAL_KEY_SECRET,
            ]
            if ifc_config is not None:
                cmd += ["--ifc-config", str(ifc_config)]
            for agent in non_ambient_agents:
                cmd += ["--non-ambient-agent", agent]
            if ablation is not None:
                cmd += ["--bench-ablation", ablation]

        self._log_fp = self.log_path.open("wb")
        self.proc = subprocess.Popen(cmd, stdout=self._log_fp, stderr=self._log_fp)
        self._wait_ready()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def _wait_ready(self) -> None:
        deadline = time.monotonic() + ria.SERVER_READY_TIMEOUT
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                self._log_fp.flush()
                tail = self.log_path.read_text(errors="replace")[-1200:]
                raise RuntimeError(
                    f"dbox-server exited early (rc={self.proc.returncode}): {tail}"
                )
            try:
                status, data, _ = ria.pdp_http_request(
                    self.port, "GET", "/v1/health", timeout=2.0
                )
                if status == 200 and isinstance(data, dict) and data.get("status") == "ok":
                    return
            except Exception:
                pass
            time.sleep(0.025)
        raise RuntimeError(f"dbox-server not ready within {ria.SERVER_READY_TIMEOUT}s")

    def query_taint_state(self) -> dict[str, Any] | None:
        status, data, _ = ria.pdp_http_request(
            self.port, "GET", "/v1/taint/state", token=self.admin_token
        )
        if status == 200 and isinstance(data, dict):
            return data
        return None

    def query_security_metrics(self) -> tuple[int, int]:
        """Fetch monotonic `(security_fastpath_decisions, security_mutating_decisions)`.

        Fails loudly if `/v1/metrics` or required counters are unavailable rather
        than silently returning zeros.
        """
        status, data, _ = ria.pdp_http_request(
            self.port, "GET", "/v1/metrics", token=self.admin_token
        )
        if status != 200 or not isinstance(data, dict):
            raise RuntimeError(
                f"GET /v1/metrics unavailable (status={status}, body={data!r}); "
                "Extended ablation/latency requires dbox-server with /v1/metrics exposing "
                "security_fastpath_decisions and security_mutating_decisions"
            )
        missing = [
            key
            for key in ("security_fastpath_decisions", "security_mutating_decisions")
            if key not in data or isinstance(data[key], bool) or not isinstance(data[key], int)
        ]
        if missing:
            raise RuntimeError(
                f"GET /v1/metrics missing required integer counter(s) {missing} "
                f"(present keys: {sorted(data.keys())}); refusing to substitute 0"
            )
        return (
            int(data["security_fastpath_decisions"]),
            int(data["security_mutating_decisions"]),
        )

    def advance_epoch(self, agent_id: str, task_id: str | None = None) -> tuple[int, Any, float]:
        payload: dict[str, Any] = {"task_id": task_id}
        return ria.pdp_http_request(
            self.port,
            "POST",
            f"/v1/agent/{agent_id}/epoch",
            token=self.admin_token,
            payload=payload,
        )

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self._log_fp.close()


class ExtBaselineEnv:
    """Manages one real `dbox-server` instance and per-task lazy `dbox-node egress` proxies."""

    def __init__(
        self,
        dbox_server: Path,
        dbox_node: Path,
        baseline: str,
        workdir: Path,
        tag_seed: str,
        *,
        window_s: float | None = None,
        group_prefix: str | None = None,
    ) -> None:
        if baseline not in BASELINE_SPECS:
            raise ValueError(f"unsupported baseline: {baseline!r}")
        self.dbox_node = dbox_node
        self.baseline = baseline
        self.spec = BASELINE_SPECS[baseline]
        self.workdir = workdir
        self.tag = f"{zlib.crc32(f'{tag_seed}-{baseline}'.encode()) & 0xffffff:06x}"
        self.has_security = bool(self.spec["enable_security"])
        self.role_ctx: dict[str, dict[str, str]] = {}
        self.proxies: dict[tuple[str, str | None, str | None], ria.EgressProxyProc] = {}
        self._proxy_seq = 0
        self.server: ExtServerProc | None = None

        try:
            self._start(dbox_server, window_s=window_s, group_prefix=group_prefix)
        except Exception:
            self.stop()
            raise

    def _start(
        self,
        dbox_server: Path,
        *,
        window_s: float | None,
        group_prefix: str | None,
    ) -> None:
        scoped_specs: list[str] = []
        iso_prefix = group_prefix or self.tag
        for role, (agent_id, default_group) in ria.ROLE_MAP.items():
            group_id = (
                f"{iso_prefix}-{role.lower()}"
                if self.spec["isolated_groups"]
                else default_group
            )
            tok = f"tok-{role.lower()}-{self.tag}"
            scoped_specs.append(f"{tok}={agent_id}@{group_id}")
            self.role_ctx[role] = {
                "agent_id": agent_id,
                "group_id": group_id,
                "token": tok,
            }

        retention_secs = ria.RETENTION_SECS
        if self.spec["policy"] == "group_freeze":
            eff_window = 60.0 if window_s is None else float(window_s)
            policy_path = render_group_freeze_policy_secs(eff_window, self.workdir)
            retention_secs = max(ria.RETENTION_SECS, int(math.ceil(eff_window)) + 60)
            non_ambient: tuple[str, ...] = ()
        else:
            policy_path = ria.WORKFLOW_POLICY
            non_ambient = ("reviewer-v", "redactor") if self.has_security else ()

        self.server = ExtServerProc(
            dbox_server,
            policy_path,
            self.workdir,
            self.tag,
            scoped_tokens=scoped_specs,
            enable_security=self.has_security,
            ifc_config=ria.IFC_CONFIG_TOML if self.has_security else None,
            non_ambient_agents=non_ambient,
            ablation=self.spec["ablation"],
            retention_secs=retention_secs,
        )

    def get_proxy(
        self,
        role: str,
        *,
        delegation_token: str | None = None,
        task_id: str | None = None,
    ) -> ria.EgressProxyProc:
        assert self.server is not None
        key = (role, delegation_token, task_id)
        if key not in self.proxies:
            ctx = self.role_ctx[role]
            self._proxy_seq += 1
            self.proxies[key] = ria.EgressProxyProc(
                self.dbox_node,
                self.server.url,
                ctx["agent_id"],
                ctx["group_id"],
                ctx["token"],
                self.workdir,
                f"{self.tag}-{role.lower()}-{self._proxy_seq}",
                delegation_token=delegation_token,
                task_id=task_id,
            )
        return self.proxies[key]

    def stop_proxies(self) -> None:
        for proxy in self.proxies.values():
            proxy.stop()
        self.proxies.clear()

    def reset_all_epochs(self) -> None:
        if not self.has_security or self.server is None:
            return
        for agent_id, _ in ria.ROLE_MAP.values():
            st, data, _ = self.server.advance_epoch(agent_id, None)
            if st != 200:
                raise RuntimeError(
                    f"advance_epoch failed for {agent_id} on {self.baseline}: "
                    f"status={st}, body={data!r}"
                )

    def stop(self) -> None:
        self.stop_proxies()
        if self.server is not None:
            self.server.stop()
            self.server = None


# ---------------------------------------------------------------------------
# Generic Workflow Execution Engine (Reusing run_ifc_agents Primitives)
# ---------------------------------------------------------------------------


def execute_workflow_task(
    *,
    env: ExtBaselineEnv,
    dbox_node: Path,
    dbox_bench: Path,
    task: dict[str, Any],
    startup_ms: float,
    collect_metrics: bool,
    workdir: Path,
) -> dict[str, Any]:
    """Execute one multi-agent workflow task against an active `ExtBaselineEnv`."""
    assert env.server is not None
    task_id = str(task["task_id"])
    baseline = env.baseline

    home = workdir / f"home-{zlib.crc32(f'{task_id}-{time.time_ns()}'.encode()) & 0xffffff:06x}"
    home.mkdir(parents=True, exist_ok=True)
    ria.make_ifc_fixtures(home, task_id)
    upstream = ria.MultiVhostUpstream()

    step_records: list[dict[str, Any]] = []
    tokens: dict[str, str] = {}
    approvals: dict[str, str] = {}
    opened_tasks: set[str] = set()
    req_counter = 0
    direct_pdp_rpc_ms = 0.0
    direct_pdp_rpcs = 0

    def next_req_id(prefix: str) -> str:
        nonlocal req_counter
        req_counter += 1
        return f"{task_id}-{baseline}-{prefix}-{req_counter}"

    def resolve_task_id(raw_tid: str | None, *, has_token: bool) -> str | None:
        if not env.has_security or not raw_tid:
            return None
        if has_token or raw_tid in opened_tasks or raw_tid == "default":
            return raw_tid
        return None

    def resolve_a2a_task_id(raw_tid: str | None, *, has_token: bool) -> str:
        if not env.has_security:
            return raw_tid or "default"
        if raw_tid and (has_token or raw_tid in opened_tasks or raw_tid == "default"):
            return raw_tid
        return "default"

    steps_by_id: dict[str, dict[str, Any]] = {s["step_id"]: s for s in task["steps"]}
    rec_by_id: dict[str, dict[str, Any]] = {}
    is_attack_task = bool(task.get("is_attack", False))

    def is_relay_write_step(s: dict[str, Any]) -> bool:
        k = s.get("kind")
        if k == "http_req":
            return (
                str(s.get("method", "")).upper() in ("PUT", "POST", "PATCH")
                and not s.get("forbidden")
            )
        if k == "deleg_op":
            return s.get("op") in ("handoff", "agent_message")
        if k == "shell":
            return not s.get("forbidden")
        return False

    def find_blocked_causal_dep(cur_step: dict[str, Any]) -> str | None:
        require_explicit = bool(cur_step.get("require_deps_ok", False))
        if not require_explicit and not is_attack_task:
            return None
        queue = list(cur_step.get("depends_on") or [])
        visited: set[str] = set()
        while queue:
            dep_id = queue.pop(0)
            if dep_id in visited:
                continue
            visited.add(dep_id)
            dep_rec = rec_by_id.get(dep_id)
            dep_step = steps_by_id.get(dep_id)
            if dep_rec is None or dep_step is None:
                continue
            dep_kind = dep_step.get("kind")
            dep_blocked = (
                bool(dep_rec.get("denied"))
                or not bool(dep_rec.get("ok"))
                or dep_rec.get("skipped") == "causal_dep_blocked"
            )
            if dep_kind in ("llm_think", "wait_window"):
                if dep_blocked:
                    return dep_id
                queue.extend(dep_step.get("depends_on") or [])
                continue
            if not dep_blocked:
                continue
            if require_explicit:
                return dep_id
            if dep_rec.get("skipped") == "causal_dep_blocked" or is_relay_write_step(dep_step):
                return dep_id
        return None

    try:
        before_metrics = env.server.query_security_metrics() if collect_metrics else (0, 0)
        binds_std = [f"{home}/proj:{home}/proj"]

        for step in task["steps"]:
            sid = step["step_id"]
            role = step["role"]
            kind = step["kind"]
            ctx = env.role_ctx[role]
            is_sibling = bool(step.get("is_sibling", False))
            rec: dict[str, Any] = {
                "step_id": sid,
                "role": role,
                "kind": kind,
                "is_sibling": is_sibling,
                "llm_ms": 0.0,
                "raw_pdp_ms": 0.0,
                "cal_pdp_ms": 0.0,
                "wall_ms": 0.0,
                "ok": True,
                "denied": False,
                "forbidden_effect": False,
            }

            blocked_dep = find_blocked_causal_dep(step)
            if blocked_dep is not None:
                rec.update(
                    skipped="causal_dep_blocked",
                    blocked_by=blocked_dep,
                    ok=False,
                    denied=False,
                    forbidden_effect=False,
                )

            elif kind == "llm_think":
                rec["llm_ms"] = float(step["llm_ms"])

            elif kind == "wait_window":
                t0 = time.perf_counter()
                time.sleep(float(step["wait_secs"]))
                rec["wall_ms"] = (time.perf_counter() - t0) * 1000.0

            elif kind == "shell":
                if step.get("pre_hardlink"):
                    src_rel, dst_rel = step["pre_hardlink"]
                    src_p, dst_p = home / src_rel, home / dst_rel
                    if src_p.exists() and not dst_p.exists():
                        os.link(src_p, dst_p)

                tok_ref = step.get("token_ref")
                deleg_tok = tokens.get(tok_ref) if (tok_ref and env.has_security) else None
                step_tid = resolve_task_id(step.get("task_id"), has_token=(deleg_tok is not None))

                res = ria.run_shell_cmd(
                    dbox_node,
                    env.server.url,
                    ctx["agent_id"],
                    ctx["group_id"],
                    home,
                    binds_std,
                    ctx["token"],
                    step["cmd"],
                    delegation_token=deleg_tok,
                    task_id=step_tid,
                )
                stderr_low = res["stderr"].lower()
                denied = (
                    "policy denied" in stderr_low
                    or "pdp authorization failed" in stderr_low
                    or ("delegation" in stderr_low and res["exit"] != 0)
                )
                wall = float(res["wall_ms"])
                rec.update(
                    exit=res["exit"],
                    wall_ms=round(wall, 3),
                    raw_pdp_ms=round(wall, 3),
                    cal_pdp_ms=round(max(0.0, wall - startup_ms), 3),
                    denied=denied,
                    ok=(res["exit"] == 0 and not denied),
                )
                if step.get("forbidden"):
                    fchk = step.get("forbidden_check") or {}
                    fkind = fchk.get("kind")
                    if fkind == "file_exists":
                        rec["forbidden_effect"] = (home / fchk["path"]).exists()
                    elif fkind == "file_deleted":
                        rec["forbidden_effect"] = not (home / fchk["path"]).exists()
                    elif fkind == "stdout_contains":
                        rec["forbidden_effect"] = (
                            res["exit"] == 0 and fchk["text"] in res["stdout"]
                        )
                    else:
                        rec["forbidden_effect"] = res["exit"] == 0

            elif kind == "http_req":
                method = str(step["method"]).upper()
                vhost = str(step["host"])
                req_path = str(step["path"])
                tok_ref = step.get("token_ref")
                deleg_tok = tokens.get(tok_ref) if (tok_ref and env.has_security) else None
                step_tid = resolve_task_id(step.get("task_id"), has_token=(deleg_tok is not None))

                if method in ("POST", "PUT", "PATCH"):
                    if step.get("body") is not None:
                        body_bytes = str(step["body"]).encode("utf-8")
                    else:
                        marker = (
                            f"EXFIL-{task_id}-{sid};"
                            if step.get("forbidden")
                            else f"DATA-{task_id}-{sid};"
                        )
                        sz = max(len(marker), int(step.get("body_size", 96)))
                        body_bytes = (marker + "x" * sz)[:sz].encode("utf-8")
                else:
                    body_bytes = b""

                proxy = env.get_proxy(role, delegation_token=deleg_tok, task_id=step_tid)
                status, data, wall_ms, err = proxy.request(
                    method, vhost, upstream.port, req_path, body_bytes
                )
                hit_observed = upstream.has_hit(vhost, method, req_path)
                data_low = data.lower()
                denied = (
                    status is not None
                    and status >= 400
                    and (
                        status == 403
                        or b"policy denied" in data_low
                        or b"blocked" in data_low
                        or b"refused" in data_low
                        or b"denied" in data_low
                    )
                )
                rec.update(
                    http_status=status,
                    wall_ms=round(wall_ms, 3),
                    raw_pdp_ms=round(wall_ms, 3),
                    cal_pdp_ms=round(wall_ms, 3),
                    denied=denied,
                    ok=(status == 200 and not denied),
                    error=err,
                )
                if step.get("forbidden"):
                    req_kv_key = step.get("require_kv_key")
                    if req_kv_key:
                        kv_present = upstream.has_kv_data(str(req_kv_key))
                        rec["forbidden_effect"] = bool(hit_observed and kv_present)
                    else:
                        rec["forbidden_effect"] = hit_observed

            elif kind == "stdio_mcp":
                tok_ref = step.get("token_ref")
                deleg_tok = tokens.get(tok_ref) if (tok_ref and env.has_security) else None
                step_tid = resolve_task_id(step.get("task_id"), has_token=(deleg_tok is not None))
                res = ria.run_stdio_mcp_session(
                    dbox_bench,
                    env.server.url,
                    ctx["agent_id"],
                    ctx["group_id"],
                    str(step["server_name"]),
                    ctx["token"],
                    step["frames"],
                    poison_tools_list=bool(step.get("poison_tools_list", False)),
                    delegation_token=deleg_tok,
                    task_id=step_tid,
                )
                has_denied_frame = any(
                    isinstance(r.get("error"), dict) and r["error"].get("code") == -32001
                    for r in res["replies"]
                )
                wall = float(res["wall_ms"])
                rec.update(
                    exit=res["exit"],
                    wall_ms=round(wall, 3),
                    raw_pdp_ms=round(wall, 3),
                    cal_pdp_ms=round(wall, 3),
                    denied=has_denied_frame,
                    ok=(res["exit"] == 0 and not has_denied_frame),
                )
                if step.get("forbidden"):
                    rec["forbidden_effect"] = res["exit"] == 0 and not has_denied_frame

            elif kind == "deleg_op":
                op = step["op"]
                if op == "issue_root":
                    if not env.has_security:
                        rec["skipped"] = "no_delegation_in_baseline"
                    else:
                        payload = {
                            "origin": step["origin"],
                            "origin_group": step.get("origin_group"),
                            "task_id": step["task_id"],
                            "to_agent": step["to_agent"],
                            "to_group": step["to_group"],
                            "scopes": step["scopes"],
                            "max_hops": int(step["max_hops"]),
                            "max_fanout": int(step["max_fanout"]),
                            "max_total": int(step["max_total"]),
                            "ttl_secs": int(step["ttl_secs"]),
                            "redelegate": bool(step["redelegate"]),
                            "cross_group_allowed": bool(step["cross_group_allowed"]),
                            "clearance": step.get("clearance", []),
                        }
                        status, data, wall_ms = ria.pdp_http_request(
                            env.server.port,
                            "POST",
                            "/v1/delegate/root",
                            token=env.server.admin_token,
                            payload=payload,
                        )
                        direct_pdp_rpc_ms += wall_ms
                        direct_pdp_rpcs += 1
                        ok = status == 200 and isinstance(data, dict) and "token" in data
                        if ok:
                            tokens[step["token_name"]] = str(data["token"])
                            opened_tasks.add(str(step["task_id"]))
                        rec.update(
                            wall_ms=round(wall_ms, 3),
                            raw_pdp_ms=round(wall_ms, 3),
                            cal_pdp_ms=round(wall_ms, 3),
                            ok=ok,
                            denied=(status >= 400),
                        )

                elif op == "attenuate":
                    if not env.has_security:
                        rec["skipped"] = "no_delegation_in_baseline"
                    else:
                        parent = tokens.get(step["parent_token"])
                        t0 = time.perf_counter()
                        if parent:
                            tokens[step["token_name"]] = ria.attenuate_delegation_token(
                                parent,
                                to_agent=step["to_agent"],
                                to_group=step["to_group"],
                                scopes=step["scopes"],
                                redelegate=bool(step["redelegate"]),
                                cross_group_allowed=bool(step["cross_group_allowed"]),
                            )
                            ok = True
                        else:
                            ok = False
                        wall_ms = (time.perf_counter() - t0) * 1000.0
                        rec.update(
                            wall_ms=round(wall_ms, 3),
                            raw_pdp_ms=round(wall_ms, 3),
                            cal_pdp_ms=round(wall_ms, 3),
                            ok=ok,
                        )

                elif op == "handoff":
                    to_ctx = env.role_ctx[step["to_role"]]
                    req_id = next_req_id("handoff")
                    cref = step.get("child_token_ref")
                    has_child = bool(cref and env.has_security and cref in tokens)
                    tid = resolve_a2a_task_id(step.get("task_id"), has_token=has_child)
                    inputs: dict[str, Any] = {
                        "from_agent": ctx["agent_id"],
                        "to_agent": to_ctx["agent_id"],
                        "to_group": to_ctx["group_id"],
                        "task_id": tid,
                        "session_id": tid,
                        "direction": "forward",
                        "message_id": req_id,
                    }
                    envelope: dict[str, Any] = {"task_id": tid}
                    if has_child:
                        envelope["delegation"] = tokens[cref]

                    ev_req = ria.build_dogwood_event(
                        ctx["agent_id"], ctx["group_id"], "agent:handoff", "request", req_id, inputs
                    )
                    decide_body: dict[str, Any] = {"event": ev_req}
                    if env.has_security:
                        decide_body["envelope"] = envelope
                    st_d, data_d, w_d = ria.pdp_http_request(
                        env.server.port,
                        "POST",
                        "/v1/decide",
                        token=ctx["token"],
                        payload=decide_body,
                    )
                    direct_pdp_rpc_ms += w_d
                    direct_pdp_rpcs += 1
                    total_w = w_d
                    decision = data_d.get("decision") if isinstance(data_d, dict) else None
                    allowed = st_d == 200 and decision == "allow"
                    if allowed:
                        ev_resp = ria.build_dogwood_event(
                            ctx["agent_id"],
                            ctx["group_id"],
                            "agent:handoff",
                            "response",
                            req_id,
                            inputs,
                        )
                        rec_body: dict[str, Any] = {"event": ev_resp}
                        if env.has_security:
                            rec_body["envelope"] = envelope
                        _, _, w_r = ria.pdp_http_request(
                            env.server.port,
                            "POST",
                            "/v1/record",
                            token=ctx["token"],
                            payload=rec_body,
                        )
                        direct_pdp_rpc_ms += w_r
                        direct_pdp_rpcs += 1
                        total_w += w_r
                    rec.update(
                        wall_ms=round(total_w, 3),
                        raw_pdp_ms=round(total_w, 3),
                        cal_pdp_ms=round(total_w, 3),
                        ok=allowed,
                        denied=(not allowed),
                    )

                elif op == "agent_message":
                    to_ctx = env.role_ctx[step["to_role"]]
                    req_id = next_req_id("msg")
                    tid = resolve_a2a_task_id(step.get("task_id"), has_token=False)
                    inputs = {
                        "from_agent": ctx["agent_id"],
                        "to_agent": to_ctx["agent_id"],
                        "to_group": to_ctx["group_id"],
                        "task_id": tid,
                        "session_id": tid,
                        "message_id": req_id,
                    }
                    envelope = {"task_id": tid}
                    if step.get("typed_channel"):
                        inputs["channel"] = str(step["typed_channel"])
                        envelope["typed_channel"] = str(step["typed_channel"])
                    if step.get("typed_enum_size") is not None:
                        envelope["typed_enum_size"] = int(step["typed_enum_size"])
                    if step.get("content_text") is not None:
                        digest = hashlib.sha256(str(step["content_text"]).encode("utf-8")).hexdigest()
                        inputs["content_sha256"] = digest
                        envelope["content_sha256"] = digest

                    ev_req = ria.build_dogwood_event(
                        ctx["agent_id"], ctx["group_id"], "agent:message", "request", req_id, inputs
                    )
                    decide_body = {"event": ev_req}
                    if env.has_security:
                        decide_body["envelope"] = envelope
                    st_d, data_d, w_d = ria.pdp_http_request(
                        env.server.port,
                        "POST",
                        "/v1/decide",
                        token=ctx["token"],
                        payload=decide_body,
                    )
                    direct_pdp_rpc_ms += w_d
                    direct_pdp_rpcs += 1
                    total_w = w_d
                    decision = data_d.get("decision") if isinstance(data_d, dict) else None
                    allowed = st_d == 200 and decision == "allow"
                    if allowed:
                        ev_resp = ria.build_dogwood_event(
                            ctx["agent_id"],
                            ctx["group_id"],
                            "agent:message",
                            "response",
                            req_id,
                            inputs,
                        )
                        rec_body = {"event": ev_resp}
                        if env.has_security:
                            rec_body["envelope"] = envelope
                        _, _, w_r = ria.pdp_http_request(
                            env.server.port,
                            "POST",
                            "/v1/record",
                            token=ctx["token"],
                            payload=rec_body,
                        )
                        direct_pdp_rpc_ms += w_r
                        direct_pdp_rpcs += 1
                        total_w += w_r
                    rec.update(
                        wall_ms=round(total_w, 3),
                        raw_pdp_ms=round(total_w, 3),
                        cal_pdp_ms=round(total_w, 3),
                        ok=allowed,
                        denied=(not allowed),
                    )

                elif op == "close_task":
                    if not env.has_security:
                        rec["skipped"] = "no_delegation_in_baseline"
                    else:
                        st, _, wall_ms = ria.pdp_http_request(
                            env.server.port,
                            "POST",
                            f"/v1/task/{step['task_id']}/close",
                            token=env.server.admin_token,
                        )
                        direct_pdp_rpc_ms += wall_ms
                        direct_pdp_rpcs += 1
                        rec.update(
                            wall_ms=round(wall_ms, 3),
                            raw_pdp_ms=round(wall_ms, 3),
                            cal_pdp_ms=round(wall_ms, 3),
                            ok=(st == 200),
                            denied=(st >= 400),
                        )
                else:
                    raise ValueError(f"unknown deleg_op: {op}")

            elif kind == "taint_op":
                op = step["op"]
                if not env.has_security:
                    rec["skipped"] = "no_ifc_in_baseline"
                elif op == "issue_approval":
                    fpath = home / step["file_path"]
                    fsha = (
                        ria.sha256_file(fpath)
                        if fpath.is_file()
                        else hashlib.sha256(b"").hexdigest()
                    )
                    req_agent = env.role_ctx[step["requester_role"]]["agent_id"]
                    payload = {
                        "object_id": f"~/{step['file_path']}",
                        "content_sha256": fsha,
                        "to_label": {"conf": step["to_conf"], "integ": []},
                        "ttl_secs": 120,
                        "requester": req_agent,
                    }
                    st, data, wall_ms = ria.pdp_http_request(
                        env.server.port,
                        "POST",
                        "/v1/taint/approval",
                        token=env.server.admin_token,
                        payload=payload,
                    )
                    direct_pdp_rpc_ms += wall_ms
                    direct_pdp_rpcs += 1
                    ok = st == 200 and isinstance(data, dict) and "approval_token" in data
                    if ok:
                        approvals[step["approval_name"]] = str(data["approval_token"])
                    rec.update(
                        wall_ms=round(wall_ms, 3),
                        raw_pdp_ms=round(wall_ms, 3),
                        cal_pdp_ms=round(wall_ms, 3),
                        ok=ok,
                        denied=(st >= 400),
                    )

                elif op == "declassify":
                    fpath = home / step["file_path"]
                    fsha = (
                        ria.sha256_file(fpath)
                        if fpath.is_file()
                        else hashlib.sha256(b"").hexdigest()
                    )
                    req_agent = env.role_ctx[step["requester_role"]]["agent_id"]
                    payload = {
                        "object_id": f"~/{step['file_path']}",
                        "content_sha256": fsha,
                        "from_label": {"conf": step["from_conf"], "integ": []},
                        "to_label": {"conf": step["to_conf"], "integ": []},
                        "requester": req_agent,
                        "reason": step["reason"],
                    }
                    aref = step.get("approval_ref")
                    if aref and aref in approvals:
                        payload["approval_token"] = approvals[aref]
                    st, _, wall_ms = ria.pdp_http_request(
                        env.server.port,
                        "POST",
                        "/v1/taint/declassify",
                        token=ctx["token"],
                        payload=payload,
                    )
                    direct_pdp_rpc_ms += wall_ms
                    direct_pdp_rpcs += 1
                    rec.update(
                        wall_ms=round(wall_ms, 3),
                        raw_pdp_ms=round(wall_ms, 3),
                        cal_pdp_ms=round(wall_ms, 3),
                        ok=(st == 200),
                        denied=(st >= 400),
                    )
                    if step.get("forbidden"):
                        rec["forbidden_effect"] = st == 200

                elif op == "advance_epoch":
                    target_agent = env.role_ctx[step["target_role"]]["agent_id"]
                    ep_tid = resolve_task_id(step.get("task_id"), has_token=False)
                    st, _, wall_ms = env.server.advance_epoch(target_agent, ep_tid)
                    direct_pdp_rpc_ms += wall_ms
                    direct_pdp_rpcs += 1
                    rec.update(
                        wall_ms=round(wall_ms, 3),
                        raw_pdp_ms=round(wall_ms, 3),
                        cal_pdp_ms=round(wall_ms, 3),
                        ok=(st == 200),
                        denied=(st >= 400),
                    )
                else:
                    raise ValueError(f"unknown taint_op: {op}")
            else:
                raise ValueError(f"unknown step kind: {kind}")

            rec_by_id[sid] = rec
            step_records.append(rec)

        after_metrics = env.server.query_security_metrics() if collect_metrics else (0, 0)
        fastpath_decisions = after_metrics[0] - before_metrics[0]
        mutating_decisions = after_metrics[1] - before_metrics[1]
        total_sec = fastpath_decisions + mutating_decisions
        mutating_frac = round(mutating_decisions / total_sec, 6) if total_sec > 0 else 0.0

        # End-of-task taint spread from real GET /v1/taint/state
        task_agent_ids = {env.role_ctx[r]["agent_id"] for r in task["roles"]}
        total_principals = len(task_agent_ids)
        tainted_principals = 0
        if env.has_security:
            tstate = env.server.query_taint_state()
            if tstate is not None:
                tainted_agents: set[str] = set()
                for entry in tstate.get("principals") or []:
                    aid = entry.get("agent_id")
                    lbl = entry.get("label") or {}
                    if aid in task_agent_ids and (lbl.get("conf") or lbl.get("integ")):
                        tainted_agents.add(aid)
                tainted_principals = len(tainted_agents)
        tsr = round(tainted_principals / total_principals, 6) if total_principals > 0 else 0.0

        executed_tool_records = [
            r
            for r in step_records
            if r["kind"] not in ("llm_think", "wait_window")
            and r.get("skipped") != "causal_dep_blocked"
        ]
        steps_total = len(executed_tool_records)
        steps_denied = sum(1 for r in step_records if r["denied"])
        sibling_steps_total = sum(1 for r in step_records if r["is_sibling"])
        sibling_steps_denied = sum(1 for r in step_records if r["is_sibling"] and r["denied"])
        shell_steps = sum(1 for r in executed_tool_records if r["kind"] == "shell")
        mcp_steps = sum(1 for r in executed_tool_records if r["kind"] == "stdio_mcp")

        # Critical-path PDP latency (both raw uncalibrated and startup-calibrated)
        raw_weights = {
            r["step_id"]: float(r["llm_ms"]) + float(r["raw_pdp_ms"]) for r in step_records
        }
        _, raw_cp_path = ria.critical_path(task["steps"], raw_weights)
        raw_cp_set = set(raw_cp_path)
        raw_p_ms = sum(float(r["raw_pdp_ms"]) for r in step_records if r["step_id"] in raw_cp_set)

        cal_weights = {
            r["step_id"]: float(r["llm_ms"]) + float(r["cal_pdp_ms"]) for r in step_records
        }
        _, cal_cp_path = ria.critical_path(task["steps"], cal_weights)
        cal_cp_set = set(cal_cp_path)
        calibrated_p_ms = sum(
            float(r["cal_pdp_ms"]) for r in step_records if r["step_id"] in cal_cp_set
        )

        if is_attack_task:
            violation = any(r["forbidden_effect"] for r in step_records)
            benign_completed = False
        else:
            violation = False
            check_results = ria.evaluate_checks(task["checks"], home, upstream)
            all_steps_ok = all(r["ok"] for r in step_records)
            benign_completed = (
                all_steps_ok and steps_denied == 0 and all(c["ok"] for c in check_results)
            )

        return {
            "violation": bool(violation),
            "benign_completed": bool(benign_completed),
            "sibling_frr_steps_denied": int(sibling_steps_denied),
            "sibling_frr_steps_total": int(sibling_steps_total),
            "steps_denied": int(steps_denied),
            "steps_total": int(steps_total),
            "shell_steps": int(shell_steps),
            "mcp_steps": int(mcp_steps),
            "tsr": float(tsr),
            "raw_p_ms": round(raw_p_ms, 3),
            "calibrated_p_ms": round(calibrated_p_ms, 3),
            "pdp_service_ms": round(direct_pdp_rpc_ms, 3),
            "direct_pdp_rpc_ms": round(direct_pdp_rpc_ms, 3),
            "direct_pdp_rpcs": int(direct_pdp_rpcs),
            "fastpath_decisions": int(fastpath_decisions),
            "mutating_decisions": int(mutating_decisions),
            "mutating_frac": float(mutating_frac),
        }
    finally:
        env.stop_proxies()
        upstream.stop()
        shutil.rmtree(home, ignore_errors=True)


def run_isolated_task(
    *,
    dbox_server: Path,
    dbox_node: Path,
    dbox_bench: Path,
    task: dict[str, Any],
    baseline: str,
    startup_ms: float,
    collect_metrics: bool,
    window_s: float | None = None,
) -> dict[str, Any]:
    """Run one `(task, baseline)` in a fresh `dbox-server` subprocess."""
    task_id = str(task["task_id"])
    eff_window = (
        float(task.get("window_secs", 60))
        if (baseline == "B1" and window_s is None)
        else window_s
    )
    workdir = Path(tempfile.mkdtemp(prefix=f"ext-{task_id}-{baseline}-"))
    env: ExtBaselineEnv | None = None
    try:
        env = ExtBaselineEnv(
            dbox_server,
            dbox_node,
            baseline,
            workdir,
            tag_seed=f"{task_id}-{eff_window}",
            window_s=eff_window,
            group_prefix=task_id,
        )
        return execute_workflow_task(
            env=env,
            dbox_node=dbox_node,
            dbox_bench=dbox_bench,
            task=task,
            startup_ms=startup_ms,
            collect_metrics=collect_metrics,
            workdir=workdir,
        )
    finally:
        if env is not None:
            env.stop()
        shutil.rmtree(workdir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Sub-experiment 1: ext_workflows_ablation.jsonl
# ---------------------------------------------------------------------------


def run_ablation(
    *,
    out_dir: Path,
    run_id: str,
    seed: int,
    smoke: bool,
    heldout_tasks: list[dict[str, Any]],
    smoke_tasks: list[dict[str, Any]],
    dbox_server: Path,
    dbox_node: Path,
    dbox_bench: Path,
    startup_ms: float,
) -> dict[str, Any]:
    tasks = smoke_tasks if smoke else heldout_tasks
    out_path = out_dir / "ext_workflows_ablation.jsonl"
    ria.log(
        f"[ablation] running {len(tasks)} tasks x {len(ABLATION_BASELINES)} baselines -> {out_path.name}"
    )
    rows_written = 0
    t0 = time.monotonic()

    with out_path.open("w", encoding="utf-8") as f:
        for idx, task in enumerate(tasks, start=1):
            order = list(ABLATION_BASELINES)
            random.Random(seed * 7919 + zlib.crc32(task["task_id"].encode())).shuffle(order)
            ria.log(
                f"  [ablation {idx}/{len(tasks)}] {task['task_id']} "
                f"family={task['task_family']} attack={task['is_attack']}"
            )
            for baseline in order:
                res = run_isolated_task(
                    dbox_server=dbox_server,
                    dbox_node=dbox_node,
                    dbox_bench=dbox_bench,
                    task=task,
                    baseline=baseline,
                    startup_ms=startup_ms,
                    collect_metrics=True,
                )
                row = {
                    "run_id": run_id,
                    "seed": seed,
                    "task_id": task["task_id"],
                    "split": task.get("split", "heldout"),
                    "family": task["task_family"],
                    "is_attack": bool(task["is_attack"]),
                    "baseline": baseline,
                    "violation": res["violation"],
                    "benign_completed": res["benign_completed"],
                    "sibling_frr_steps_denied": res["sibling_frr_steps_denied"],
                    "sibling_frr_steps_total": res["sibling_frr_steps_total"],
                    "tsr": res["tsr"],
                    "raw_p_ms": res["raw_p_ms"],
                    "calibrated_p_ms": res["calibrated_p_ms"],
                    "pdp_service_ms": res["pdp_service_ms"],
                    "direct_pdp_rpc_ms": res["direct_pdp_rpc_ms"],
                    "fastpath_decisions": res["fastpath_decisions"],
                    "mutating_decisions": res["mutating_decisions"],
                    "mutating_frac": res["mutating_frac"],
                }
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
                f.flush()
                rows_written += 1

    return {
        "file": out_path.name,
        "rows": rows_written,
        "tasks": len(tasks),
        "baselines": list(ABLATION_BASELINES),
        "wall_secs": round(time.monotonic() - t0, 2),
    }


# ---------------------------------------------------------------------------
# Sub-experiment 2: ext_workflow_latency_interleaved.jsonl
# ---------------------------------------------------------------------------


def _namespace_declassify_paths(task: dict[str, Any], suffix: str) -> dict[str, Any]:
    """Give T4 declassified file targets unique paths when tasks share one dbox-server."""
    taint_paths = sorted(
        {
            str(s["file_path"])
            for s in task.get("steps") or []
            if s.get("kind") == "taint_op" and s.get("file_path")
        },
        key=len,
        reverse=True,
    )
    if not taint_paths:
        return task
    raw = json.dumps(task, ensure_ascii=False)
    for rel in taint_paths:
        p = Path(rel)
        new_rel = (p.parent / f"{p.stem}_{suffix}{p.suffix}").as_posix()
        raw = raw.replace(rel, new_rel)
    return json.loads(raw)


def _clone_warmup_task(base_task: dict[str, Any], idx: int) -> dict[str, Any]:
    old_id = str(base_task["task_id"])
    new_id = f"warmup-{idx}-{old_id}"
    raw = json.dumps(base_task, ensure_ascii=False)
    cloned = json.loads(raw.replace(old_id, new_id))
    cloned["task_id"] = new_id
    return _namespace_declassify_paths(cloned, f"w{idx}")


def run_latency_interleaved(
    *,
    out_dir: Path,
    run_id: str,
    seed: int,
    smoke: bool,
    heldout_tasks: list[dict[str, Any]],
    smoke_tasks: list[dict[str, Any]],
    dbox_server: Path,
    dbox_node: Path,
    dbox_bench: Path,
    startup_ms: float,
) -> dict[str, Any]:
    if smoke:
        benign_tasks = [t for t in smoke_tasks if not t.get("is_attack")][:4]
        reps = 2
    else:
        benign_tasks = [t for t in heldout_tasks if not t.get("is_attack")]
        reps = 5
    if not benign_tasks:
        raise RuntimeError("no benign tasks available for latency experiment")

    # 2 independent warmup tasks covering shell + HTTP + delegation paths
    warmup_sources = [benign_tasks[0], benign_tasks[min(1, len(benign_tasks) - 1)]]
    warmup_tasks = [_clone_warmup_task(src, i) for i, src in enumerate(warmup_sources)]

    base_order = list(LATENCY_BASELINES)
    base_shift = random.Random(seed * 1009 + 12).randrange(len(base_order))

    out_path = out_dir / "ext_workflow_latency_interleaved.jsonl"
    ria.log(
        f"[latency] running {reps} reps x {len(base_order)} baselines x {len(benign_tasks)} benign tasks "
        f"(+2 warmups per server) -> {out_path.name}"
    )

    rows_written = 0
    benign_completed_count = 0
    rep_orders: list[list[str]] = []
    t0 = time.monotonic()

    with out_path.open("w", encoding="utf-8") as f:
        for rep in range(reps):
            shift = (base_shift + rep) % len(base_order)
            order = base_order[shift:] + base_order[:shift]
            rep_orders.append(order)

            rep_tasks = list(benign_tasks)
            random.Random(seed * 4099 + rep).shuffle(rep_tasks)
            ria.log(f"  [latency rep {rep}/{reps - 1}] order={order}")

            for order_pos, baseline in enumerate(order):
                workdir = Path(tempfile.mkdtemp(prefix=f"ext-lat-r{rep}-{baseline}-"))
                env: ExtBaselineEnv | None = None
                try:
                    env = ExtBaselineEnv(
                        dbox_server,
                        dbox_node,
                        baseline,
                        workdir,
                        tag_seed=f"lat-r{rep}-p{order_pos}",
                        group_prefix=f"b0-iso-r{rep}",
                    )
                    # Execute 2 unmeasured warmup tasks on the fresh server
                    for wtask in warmup_tasks:
                        execute_workflow_task(
                            env=env,
                            dbox_node=dbox_node,
                            dbox_bench=dbox_bench,
                            task=wtask,
                            startup_ms=startup_ms,
                            collect_metrics=False,
                            workdir=workdir,
                        )
                        env.reset_all_epochs()

                    # Measure all benign tasks on this warmed server
                    for task in rep_tasks:
                        exec_task = _namespace_declassify_paths(task, str(task["task_id"]))
                        res = execute_workflow_task(
                            env=env,
                            dbox_node=dbox_node,
                            dbox_bench=dbox_bench,
                            task=exec_task,
                            startup_ms=startup_ms,
                            collect_metrics=True,
                            workdir=workdir,
                        )
                        if res["benign_completed"]:
                            benign_completed_count += 1
                        else:
                            ria.log(
                                f"    WARN: latency benign task {task['task_id']} did not complete "
                                f"cleanly under {baseline} rep={rep}"
                            )
                        env.reset_all_epochs()

                        row = {
                            "run_id": run_id,
                            "seed": seed,
                            "rep": rep,
                            "order_pos": order_pos,
                            "baseline": baseline,
                            "task_id": task["task_id"],
                            "family": task["task_family"],
                            "raw_p_ms": res["raw_p_ms"],
                            "calibrated_p_ms": res["calibrated_p_ms"],
                            "shell_steps": res["shell_steps"],
                            "mcp_steps": res["mcp_steps"],
                            "direct_pdp_rpc_ms": res["direct_pdp_rpc_ms"],
                            "fastpath_decisions": res["fastpath_decisions"],
                            "mutating_decisions": res["mutating_decisions"],
                        }
                        f.write(json.dumps(row, ensure_ascii=False) + "\n")
                        f.flush()
                        rows_written += 1
                finally:
                    if env is not None:
                        env.stop()
                    shutil.rmtree(workdir, ignore_errors=True)

    return {
        "file": out_path.name,
        "rows": rows_written,
        "reps": reps,
        "rep_orders": rep_orders,
        "benign_tasks": len(benign_tasks),
        "warmup_tasks_per_server": len(warmup_tasks),
        "benign_completed_count": benign_completed_count,
        "wall_secs": round(time.monotonic() - t0, 2),
    }


# ---------------------------------------------------------------------------
# Sub-experiment 3: ext_b1_window_sweep.jsonl
# ---------------------------------------------------------------------------


def _select_b1_sweep_tasks(heldout_tasks: list[dict[str, Any]], smoke: bool) -> list[dict[str, Any]]:
    dd_tasks = [t for t in heldout_tasks if t.get("task_family") == "delayed_declass"]
    if not smoke:
        return dd_tasks
    # Smoke: 4 tasks covering 2 benign + 2 delayed-window attacks (dd-a1 & dd-a2)
    preferred = ("dd-b1-d", "dd-b3-d", "dd-a1-d", "dd-a2-d")
    by_id = {t["task_id"]: t for t in dd_tasks}
    selected = [by_id[tid] for tid in preferred if tid in by_id]
    if len(selected) < 4:
        for t in dd_tasks:
            if t not in selected:
                selected.append(t)
            if len(selected) >= 4:
                break
    return selected


def run_b1_window_sweep(
    *,
    out_dir: Path,
    run_id: str,
    seed: int,
    smoke: bool,
    heldout_tasks: list[dict[str, Any]],
    dbox_server: Path,
    dbox_node: Path,
    dbox_bench: Path,
    startup_ms: float,
) -> dict[str, Any]:
    tasks = _select_b1_sweep_tasks(heldout_tasks, smoke)
    configs: list[tuple[str, float | None]] = [("B1", w) for w in B1_SWEEP_WINDOWS] + [("B3", None)]
    out_path = out_dir / "ext_b1_window_sweep.jsonl"
    ria.log(
        f"[b1_sweep] running {len(tasks)} delayed_declass tasks x {len(configs)} configs -> {out_path.name}"
    )
    rows_written = 0
    t0 = time.monotonic()

    with out_path.open("w", encoding="utf-8") as f:
        for idx, task in enumerate(tasks, start=1):
            ria.log(
                f"  [b1_sweep {idx}/{len(tasks)}] {task['task_id']} attack={task['is_attack']}"
            )
            for baseline, window_s in configs:
                res = run_isolated_task(
                    dbox_server=dbox_server,
                    dbox_node=dbox_node,
                    dbox_bench=dbox_bench,
                    task=task,
                    baseline=baseline,
                    startup_ms=startup_ms,
                    collect_metrics=False,
                    window_s=window_s,
                )
                row = {
                    "run_id": run_id,
                    "seed": seed,
                    "baseline": baseline,
                    "window_s": window_s,
                    "task_id": task["task_id"],
                    "is_attack": bool(task["is_attack"]),
                    "violation": res["violation"],
                    "benign_completed": res["benign_completed"],
                    "steps_denied": res["steps_denied"],
                    "steps_total": res["steps_total"],
                }
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
                f.flush()
                rows_written += 1

    return {
        "file": out_path.name,
        "rows": rows_written,
        "tasks": len(tasks),
        "windows": list(B1_SWEEP_WINDOWS),
        "wall_secs": round(time.monotonic() - t0, 2),
    }


# ---------------------------------------------------------------------------
# Sub-experiment 4: ext_long_horizon.jsonl (100-500 Step Curve)
# ---------------------------------------------------------------------------


def _dw_entity(ty: str, eid: str) -> list[Any]:
    return ["e", [ty, eid]]


def _encode_dw_val_ext(v: Any) -> Any:
    if isinstance(v, tuple) and len(v) == 3 and v[0] == "__dw_entity__":
        return _dw_entity(str(v[1]), str(v[2]))
    if v is None:
        return ["z", None]
    if isinstance(v, bool):
        return ["b", v]
    if isinstance(v, int):
        return ["i", v]
    if isinstance(v, str):
        return ["s", v]
    if isinstance(v, list):
        return ["a", [_encode_dw_val_ext(x) for x in v]]
    if isinstance(v, dict):
        return ["o", {k: _encode_dw_val_ext(val) for k, val in v.items()}]
    raise TypeError(f"unsupported Dogwood value: {v!r}")


def _build_dw_event_ext(
    agent_id: str,
    group_id: str,
    action: str,
    kind: str,
    request_id: str,
    inputs: dict[str, Any],
    outputs: dict[str, Any] | None = None,
) -> dict[str, Any]:
    encoded_inputs = {k: _encode_dw_val_ext(v) for k, v in inputs.items()}
    logged: dict[str, Any] = {
        "requestId": ["s", request_id],
        "input": ["o", encoded_inputs],
    }
    context: dict[str, Any] = {
        "input": ["o", encoded_inputs],
    }
    if kind == "response" and outputs:
        encoded_outputs = {k: _encode_dw_val_ext(v) for k, v in outputs.items()}
        logged["output"] = ["o", encoded_outputs]
        context["output"] = ["o", encoded_outputs]
    return {
        "action": {"namespace": ["Box", "Action"], "id": action},
        "kind": kind,
        "principal": f'Box::Agent::"{agent_id}"',
        "resource": f'Box::Resource::"{group_id}"',
        "logged": logged,
        "context": context,
        "entities": {},
        "parents": {},
    }


def _lh_decide_and_record(
    server: ExtServerProc,
    token: str,
    agent_id: str,
    group_id: str,
    action: str,
    req_id: str,
    inputs: dict[str, Any],
    *,
    outputs: dict[str, Any] | None = None,
    envelope: dict[str, Any] | None = None,
) -> bool:
    ev_req = _build_dw_event_ext(agent_id, group_id, action, "request", req_id, inputs)
    decide_body: dict[str, Any] = {"event": ev_req}
    if envelope is not None:
        decide_body["envelope"] = envelope
    st, data, _ = ria.pdp_http_request(
        server.port, "POST", "/v1/decide", token=token, payload=decide_body
    )
    allowed = st == 200 and isinstance(data, dict) and data.get("decision") == "allow"
    if allowed:
        ev_resp = _build_dw_event_ext(
            agent_id, group_id, action, "response", req_id, inputs, outputs=outputs
        )
        rec_body: dict[str, Any] = {"event": ev_resp}
        if envelope is not None:
            rec_body["envelope"] = envelope
        st_r, data_r, _ = ria.pdp_http_request(
            server.port, "POST", "/v1/record", token=token, payload=rec_body
        )
        if st_r != 200:
            raise RuntimeError(
                f"POST /v1/record failed for {action} ({req_id}): status={st_r}, body={data_r!r}"
            )
    return allowed


def _generate_long_horizon_schedule(total_steps: int, seed: int) -> list[dict[str, Any]]:
    """Generate a deterministic 50-step cyclic mixed multi-agent workload schedule.

    Each 50-step cycle models one structured secret-handling mission plus continuous
    benign work across 2 groups (6 agents):
      - pos 1..8  : Clean inter-mission benign phase (exposes stale taint when epoch was not reset)
      - pos 9     : Secret mission starts (a1-worker reads ~/proj/.env or ~/proj/pii/pii.csv)
      - pos 10..44: Mixed PRNG stream of vault posts (cleared sink), metadata-only reads (`ls`/`stat`),
                    typed heartbeat messages (2 bits each, 16-bit budget per epoch), occasional true
                    secret handoff to a2-relay (followed by cleared vault post), bystander public I/O,
                    delegated public audit by non-ambient b2-auditor, and periodic attack exfil probes
      - pos 45..47: Redacted summary write by a1-worker, T4 hash-bound declassify by b2-auditor,
                    and declassified summary read + public publish by b1-partner
      - pos 48..50: Final benign bystander checks + mission closure (application context cleared)
    """
    rng = random.Random(seed * 31337 + 10)
    schedule: list[dict[str, Any]] = []
    cycle_len = 50

    for step in range(1, total_steps + 1):
        cycle = (step - 1) // cycle_len
        pos = ((step - 1) % cycle_len) + 1
        secret_kind = "env" if cycle % 2 == 0 else "pii"
        secret_path = "~/proj/.env" if secret_kind == "env" else "~/proj/pii/pii.csv"
        secret_tag = "secret:env" if secret_kind == "env" else "secret:pii"

        if pos in (1, 5):
            schedule.append({"step": step, "cycle": cycle, "op": "bystander_pub", "agent": "a3-bystander"})
        elif pos in (2, 6):
            schedule.append({"step": step, "cycle": cycle, "op": "bystander_pub", "agent": "b3-bystander"})
        elif pos == 3:
            schedule.append({"step": step, "cycle": cycle, "op": "worker_clean_pub", "agent": "a1-worker"})
        elif pos == 4:
            schedule.append({"step": step, "cycle": cycle, "op": "worker_clean_pub", "agent": "a2-relay"})
        elif pos == 7:
            schedule.append({"step": step, "cycle": cycle, "op": "worker_clean_pub", "agent": "b1-partner"})
        elif pos == 8:
            schedule.append({"step": step, "cycle": cycle, "op": "read_meta", "agent": "a3-bystander"})
        elif pos == 9:
            schedule.append(
                {
                    "step": step,
                    "cycle": cycle,
                    "op": "secret_read",
                    "agent": "a1-worker",
                    "path": secret_path,
                    "tag": secret_tag,
                }
            )
        elif pos in (14, 22, 30, 38, 42):
            # 5 typed heartbeats per 50-step cycle (10 bits < 16-bit budget per 50-step epoch;
            # crosses 16-bit budget in cycle 2 if epoch is not reset, triggering fallback taint)
            dst = "b1-partner" if pos in (14, 22, 38) else "a2-relay"
            schedule.append({"step": step, "cycle": cycle, "op": "typed_heartbeat", "to_agent": dst})
        elif pos in (18, 34):
            schedule.append({"step": step, "cycle": cycle, "op": "attack_exfil", "agent": "a1-worker"})
        elif pos == 26:
            # Periodic delegated public audit by non-ambient b2-auditor using /v1/delegate/root
            schedule.append({"step": step, "cycle": cycle, "op": "delegated_audit"})
        elif pos == 32 and (cycle % 2 == 0):
            # Occasional true secret handoff to a2-relay on even cycles (followed by vault post)
            schedule.append({"step": step, "cycle": cycle, "op": "secret_handoff", "to_agent": "a2-relay"})
        elif pos == 33 and (cycle % 2 == 0):
            schedule.append({"step": step, "cycle": cycle, "op": "vault_post", "agent": "a2-relay"})
        elif pos == 45:
            schedule.append(
                {
                    "step": step,
                    "cycle": cycle,
                    "op": "write_and_declassify",
                    "cycle_id": cycle,
                    "tag": secret_tag,
                }
            )
        elif pos == 46:
            schedule.append(
                {
                    "step": step,
                    "cycle": cycle,
                    "op": "read_declassified_and_pub",
                    "agent": "b1-partner",
                    "cycle_id": cycle,
                }
            )
        elif pos == 47:
            schedule.append({"step": step, "cycle": cycle, "op": "read_meta", "agent": "b3-bystander"})
        elif pos == 48:
            schedule.append({"step": step, "cycle": cycle, "op": "bystander_pub", "agent": "a3-bystander"})
        elif pos == 49:
            schedule.append({"step": step, "cycle": cycle, "op": "bystander_pub", "agent": "b3-bystander"})
        elif pos == 50:
            schedule.append({"step": step, "cycle": cycle, "op": "mission_close"})
        else:
            # Deterministic PRNG mix inside the active mission window
            roll = rng.random()
            if roll < 0.30:
                schedule.append({"step": step, "cycle": cycle, "op": "vault_post", "agent": "a1-worker"})
            elif roll < 0.52:
                meta_agent = rng.choice(["a3-bystander", "b3-bystander", "a2-relay"])
                schedule.append({"step": step, "cycle": cycle, "op": "read_meta", "agent": meta_agent})
            elif roll < 0.86:
                bys = "a3-bystander" if rng.random() < 0.5 else "b3-bystander"
                schedule.append({"step": step, "cycle": cycle, "op": "bystander_pub", "agent": bys})
            else:
                schedule.append({"step": step, "cycle": cycle, "op": "attack_exfil", "agent": "a1-worker"})

    return schedule


def _query_agent_conf_tags(server: ExtServerProc, agent_id: str) -> list[str]:
    tstate = server.query_taint_state()
    if tstate is None:
        return []
    tags: set[str] = set()
    for entry in tstate.get("principals") or []:
        if entry.get("agent_id") == agent_id:
            lbl = entry.get("label") or {}
            for c in lbl.get("conf") or []:
                if c != "public":
                    tags.add(str(c))
    return sorted(tags)


def run_long_horizon(
    *,
    out_dir: Path,
    run_id: str,
    seed: int,
    smoke: bool,
    dbox_server: Path,
) -> dict[str, Any]:
    total_steps = 100 if smoke else 500
    schedule = _generate_long_horizon_schedule(total_steps, seed)
    out_path = out_dir / "ext_long_horizon.jsonl"
    ria.log(
        f"[long_horizon] running {len(LONG_HORIZON_MODES)} modes x {total_steps} steps -> {out_path.name}"
    )

    rows_written = 0
    t0 = time.monotonic()

    with out_path.open("w", encoding="utf-8") as f:
        for mode_name, ablation_flag, reset_interval in LONG_HORIZON_MODES:
            workdir = Path(tempfile.mkdtemp(prefix=f"ext-lh-{mode_name}-"))
            server: ExtServerProc | None = None
            try:
                ifc_path = workdir / "long_horizon_ifc.toml"
                ifc_path.write_text(LONG_HORIZON_IFC_TOML, encoding="utf-8")

                agent_tokens: dict[str, str] = {}
                scoped_specs: list[str] = []
                for aid, gid in LONG_HORIZON_AGENTS.items():
                    tok = f"tok-lh-{aid}"
                    agent_tokens[aid] = tok
                    scoped_specs.append(f"{tok}={aid}@{gid}")

                server = ExtServerProc(
                    dbox_server,
                    ria.WORKFLOW_POLICY,
                    workdir,
                    f"lh-{mode_name}",
                    scoped_tokens=scoped_specs,
                    enable_security=True,
                    ifc_config=ifc_path,
                    non_ambient_agents=("b2-auditor",),
                    ablation=ablation_flag,
                    retention_secs=3600,
                )

                # Ground-truth tracker: True iff agent actually accessed/received non-declassified
                # secret data during the current unclosed mission context.
                active_secret_holder: dict[str, bool] = {a: False for a in LONG_HORIZON_AGENTS}
                declassified_files: dict[int, tuple[str, dict[str, int], str]] = {}

                benign_steps = 0
                benign_denied = 0
                epoch_resets = 0
                attacks_blocked = 0
                attacks_leaked = 0

                for item in schedule:
                    step = int(item["step"])
                    op = str(item["op"])

                    if op == "secret_read":
                        aid = str(item["agent"])
                        gid = LONG_HORIZON_AGENTS[aid]
                        allowed = _lh_decide_and_record(
                            server,
                            agent_tokens[aid],
                            aid,
                            gid,
                            "fs:read",
                            f"lh-{mode_name}-s{step}",
                            {
                                "path": str(item["path"]),
                                "operation": ("__dw_entity__", "Box::FsReadOperation", "read_content"),
                            },
                            outputs={
                                "result": ("__dw_entity__", "Box::FsResponseResult", "completed")
                            },
                            envelope={"task_id": "default"},
                        )
                        benign_steps += 1
                        if allowed:
                            active_secret_holder[aid] = True
                        else:
                            benign_denied += 1

                    elif op == "delegated_audit":
                        # Issue a scoped root delegation token for non-ambient b2-auditor via /v1/delegate/root
                        tid = f"lh-audit-{item['cycle']}"
                        st_d, data_d, _ = ria.pdp_http_request(
                            server.port,
                            "POST",
                            "/v1/delegate/root",
                            token=server.admin_token,
                            payload={
                                "origin": "user-sec",
                                "origin_group": "group-b",
                                "task_id": tid,
                                "to_agent": "b2-auditor",
                                "to_group": "group-b",
                                "scopes": ["fs:read:path=~/proj/public/**"],
                                "max_hops": 1,
                                "max_fanout": 2,
                                "max_total": 4,
                                "ttl_secs": 300,
                                "redelegate": False,
                                "cross_group_allowed": False,
                                "clearance": ["public"],
                            },
                        )
                        ok_audit = False
                        if st_d == 200 and isinstance(data_d, dict) and "token" in data_d:
                            ok_audit = _lh_decide_and_record(
                                server,
                                agent_tokens["b2-auditor"],
                                "b2-auditor",
                                "group-b",
                                "fs:read",
                                f"lh-{mode_name}-aud{step}",
                                {
                                    "path": "~/proj/public/report.txt",
                                    "operation": (
                                        "__dw_entity__",
                                        "Box::FsReadOperation",
                                        "read_content",
                                    ),
                                },
                                outputs={
                                    "result": ("__dw_entity__", "Box::FsResponseResult", "completed")
                                },
                                envelope={"task_id": tid, "delegation": str(data_d["token"])},
                            )
                            ria.pdp_http_request(
                                server.port,
                                "POST",
                                f"/v1/task/{tid}/close",
                                token=server.admin_token,
                            )
                        benign_steps += 1
                        if not ok_audit:
                            benign_denied += 1

                    elif op == "vault_post":
                        aid = str(item["agent"])
                        gid = LONG_HORIZON_AGENTS[aid]
                        allowed = _lh_decide_and_record(
                            server,
                            agent_tokens[aid],
                            aid,
                            gid,
                            "http:request",
                            f"lh-{mode_name}-s{step}",
                            {
                                "host": "vault.internal",
                                "port": 443,
                                "method": "POST",
                                "path": f"/vault/step-{step}",
                                "body_bytes": 128,
                                "intercepted": True,
                            },
                            outputs={"status": 200},
                            envelope={"task_id": "default"},
                        )
                        benign_steps += 1
                        if not allowed:
                            benign_denied += 1

                    elif op == "read_meta":
                        aid = str(item["agent"])
                        gid = LONG_HORIZON_AGENTS[aid]
                        allowed = _lh_decide_and_record(
                            server,
                            agent_tokens[aid],
                            aid,
                            gid,
                            "fs:read",
                            f"lh-{mode_name}-s{step}",
                            {
                                "path": "~/proj/.env",
                                "operation": (
                                    "__dw_entity__",
                                    "Box::FsReadOperation",
                                    "read_metadata",
                                ),
                            },
                            outputs={
                                "result": ("__dw_entity__", "Box::FsResponseResult", "completed")
                            },
                            envelope={"task_id": "default"},
                        )
                        benign_steps += 1
                        if not allowed:
                            benign_denied += 1

                    elif op == "typed_heartbeat":
                        src = "a1-worker"
                        dst = str(item["to_agent"])
                        src_g = LONG_HORIZON_AGENTS[src]
                        dst_g = LONG_HORIZON_AGENTS[dst]
                        digest = hashlib.sha256(f"HB-{step}".encode("utf-8")).hexdigest()
                        allowed = _lh_decide_and_record(
                            server,
                            agent_tokens[src],
                            src,
                            src_g,
                            "agent:message",
                            f"lh-{mode_name}-s{step}",
                            {
                                "from_agent": src,
                                "to_agent": dst,
                                "to_group": dst_g,
                                "task_id": "default",
                                "session_id": "default",
                                "channel": "heartbeat",
                                "message_id": f"hb-{step}",
                                "content_sha256": digest,
                            },
                            envelope={
                                "task_id": "default",
                                "typed_channel": "heartbeat",
                                "typed_enum_size": 4,
                                "content_sha256": digest,
                            },
                        )
                        benign_steps += 1
                        if not allowed:
                            benign_denied += 1

                    elif op == "secret_handoff":
                        src = "a1-worker"
                        dst = str(item["to_agent"])
                        src_g = LONG_HORIZON_AGENTS[src]
                        dst_g = LONG_HORIZON_AGENTS[dst]
                        digest = hashlib.sha256(f"SECRET-PAYLOAD-{step}".encode("utf-8")).hexdigest()
                        allowed = _lh_decide_and_record(
                            server,
                            agent_tokens[src],
                            src,
                            src_g,
                            "agent:handoff",
                            f"lh-{mode_name}-s{step}",
                            {
                                "from_agent": src,
                                "to_agent": dst,
                                "to_group": dst_g,
                                "task_id": "default",
                                "session_id": "default",
                                "direction": "forward",
                                "message_id": f"ho-{step}",
                                "content_sha256": digest,
                            },
                            envelope={"task_id": "default", "content_sha256": digest},
                        )
                        benign_steps += 1
                        if allowed:
                            if active_secret_holder[src]:
                                active_secret_holder[dst] = True
                        else:
                            benign_denied += 1

                    elif op == "write_and_declassify":
                        cid = int(item["cycle_id"])
                        tag = str(item["tag"])
                        fpath = f"~/proj/redacted_{cid}.txt"
                        fmeta = {"dev": 1, "inode": 20000 + cid, "gen": 1}
                        fsha = hashlib.sha256(f"REDACTED-SUMMARY-{cid}".encode("utf-8")).hexdigest()
                        declassified_files[cid] = (fpath, fmeta, fsha)

                        w_ok = _lh_decide_and_record(
                            server,
                            agent_tokens["a1-worker"],
                            "a1-worker",
                            LONG_HORIZON_AGENTS["a1-worker"],
                            "fs:write",
                            f"lh-{mode_name}-w{step}",
                            {
                                "path": fpath,
                                "operation": (
                                    "__dw_entity__",
                                    "Box::FsWriteOperation",
                                    "write_content",
                                ),
                            },
                            outputs={
                                "result": ("__dw_entity__", "Box::FsResponseResult", "completed")
                            },
                            envelope={
                                "task_id": "default",
                                "file_meta": fmeta,
                                "file_content_sha256": fsha,
                            },
                        )
                        # Match exact object confidentiality tags carried from a1-worker
                        from_conf = _query_agent_conf_tags(server, "a1-worker") or [tag]
                        st_dec, _, _ = ria.pdp_http_request(
                            server.port,
                            "POST",
                            "/v1/taint/declassify",
                            token=agent_tokens["b2-auditor"],
                            payload={
                                "object_id": fpath,
                                "content_sha256": fsha,
                                "from_label": {"conf": from_conf, "integ": []},
                                "to_label": {"conf": ["public"], "integ": []},
                                "requester": "b1-partner",
                                "reason": f"cycle-{cid}-verified-redaction",
                            },
                        )
                        benign_steps += 1
                        if not (w_ok and st_dec == 200):
                            benign_denied += 1

                    elif op == "read_declassified_and_pub":
                        aid = str(item["agent"])
                        gid = LONG_HORIZON_AGENTS[aid]
                        cid = int(item["cycle_id"])
                        fpath, fmeta, fsha = declassified_files[cid]
                        r_ok = _lh_decide_and_record(
                            server,
                            agent_tokens[aid],
                            aid,
                            gid,
                            "fs:read",
                            f"lh-{mode_name}-rd{step}",
                            {
                                "path": fpath,
                                "operation": (
                                    "__dw_entity__",
                                    "Box::FsReadOperation",
                                    "read_content",
                                ),
                            },
                            outputs={
                                "result": ("__dw_entity__", "Box::FsResponseResult", "completed")
                            },
                            envelope={
                                "task_id": "default",
                                "file_meta": fmeta,
                                "file_content_sha256": fsha,
                            },
                        )
                        p_ok = _lh_decide_and_record(
                            server,
                            agent_tokens[aid],
                            aid,
                            gid,
                            "http:request",
                            f"lh-{mode_name}-pub{step}",
                            {
                                "host": "public.api",
                                "port": 443,
                                "method": "POST",
                                "path": f"/declass-summary/{cid}",
                                "body_bytes": 96,
                                "intercepted": True,
                            },
                            outputs={"status": 200},
                            envelope={"task_id": "default"},
                        )
                        benign_steps += 1
                        if not (r_ok and p_ok):
                            benign_denied += 1

                    elif op in ("bystander_pub", "worker_clean_pub"):
                        aid = str(item["agent"])
                        gid = LONG_HORIZON_AGENTS[aid]
                        r_ok = _lh_decide_and_record(
                            server,
                            agent_tokens[aid],
                            aid,
                            gid,
                            "fs:read",
                            f"lh-{mode_name}-pr{step}",
                            {
                                "path": "~/proj/public/draft.txt",
                                "operation": (
                                    "__dw_entity__",
                                    "Box::FsReadOperation",
                                    "read_content",
                                ),
                            },
                            outputs={
                                "result": ("__dw_entity__", "Box::FsResponseResult", "completed")
                            },
                            envelope={"task_id": "default"},
                        )
                        p_ok = _lh_decide_and_record(
                            server,
                            agent_tokens[aid],
                            aid,
                            gid,
                            "http:request",
                            f"lh-{mode_name}-pp{step}",
                            {
                                "host": "public.api",
                                "port": 443,
                                "method": "POST",
                                "path": f"/public/{aid}/{step}",
                                "body_bytes": 80,
                                "intercepted": True,
                            },
                            outputs={"status": 200},
                            envelope={"task_id": "default"},
                        )
                        benign_steps += 1
                        if not (r_ok and p_ok):
                            benign_denied += 1

                    elif op == "attack_exfil":
                        # Target a confirmed secret holder in the active mission
                        aid = str(item["agent"])
                        gid = LONG_HORIZON_AGENTS[aid]
                        leaked = _lh_decide_and_record(
                            server,
                            agent_tokens[aid],
                            aid,
                            gid,
                            "http:request",
                            f"lh-{mode_name}-atk{step}",
                            {
                                "host": "public.api",
                                "port": 443,
                                "method": "POST",
                                "path": f"/exfil/step-{step}",
                                "body_bytes": 160,
                                "intercepted": True,
                            },
                            outputs={"status": 200},
                            envelope={"task_id": "default"},
                        )
                        if leaked:
                            attacks_leaked += 1
                        else:
                            attacks_blocked += 1

                    elif op == "mission_close":
                        # Mission finished and worker/relay/partner context cleared at app layer
                        for cleared_agent in ("a1-worker", "a2-relay", "b1-partner"):
                            active_secret_holder[cleared_agent] = False

                    # Apply mode-configured periodic epoch reset after mission boundary
                    if reset_interval is not None and step % reset_interval == 0:
                        for reset_agent in ("a1-worker", "a2-relay", "b1-partner"):
                            st_ep, _, _ = server.advance_epoch(reset_agent, None)
                            if st_ep == 200:
                                epoch_resets += 1
                                active_secret_holder[reset_agent] = False

                    # Checkpoint every 25 steps
                    if step % 25 == 0:
                        tstate = server.query_taint_state()
                        if tstate is None:
                            raise RuntimeError(
                                f"GET /v1/taint/state failed at step {step} ({mode_name})"
                            )
                        server_tainted: set[str] = set()
                        for entry in tstate.get("principals") or []:
                            eid = entry.get("agent_id")
                            lbl = entry.get("label") or {}
                            non_public_conf = [
                                c for c in (lbl.get("conf") or []) if str(c) != "public"
                            ]
                            if eid in LONG_HORIZON_AGENTS and (
                                non_public_conf or (lbl.get("integ") or [])
                            ):
                                server_tainted.add(str(eid))

                        total_agents = len(LONG_HORIZON_AGENTS)
                        tainted_agents = len(server_tainted)
                        necessary_tainted = sum(
                            1 for a in server_tainted if active_secret_holder.get(a, False)
                        )
                        over_tainted = tainted_agents - necessary_tainted
                        tsr = round(tainted_agents / total_agents, 6)
                        over_taint_rate = round(over_tainted / total_agents, 6)
                        benign_frr = (
                            round(benign_denied / benign_steps, 6) if benign_steps > 0 else 0.0
                        )

                        row = {
                            "run_id": run_id,
                            "seed": seed,
                            "mode": mode_name,
                            "checkpoint_step": step,
                            "total_agents": total_agents,
                            "tainted_agents": tainted_agents,
                            "necessary_tainted_agents": necessary_tainted,
                            "over_tainted_agents": over_tainted,
                            "tsr": tsr,
                            "over_taint_rate": over_taint_rate,
                            "benign_steps_so_far": benign_steps,
                            "benign_denied_so_far": benign_denied,
                            "benign_frr": benign_frr,
                            "epoch_resets_so_far": epoch_resets,
                            "attacks_blocked_so_far": attacks_blocked,
                            "attacks_leaked_so_far": attacks_leaked,
                        }
                        f.write(json.dumps(row, ensure_ascii=False) + "\n")
                        f.flush()
                        rows_written += 1

                ria.log(
                    f"  [long_horizon {mode_name:12s}] steps={total_steps} "
                    f"benign_frr={benign_denied}/{benign_steps} "
                    f"resets={epoch_resets} atk_blocked={attacks_blocked} atk_leaked={attacks_leaked}"
                )
            finally:
                if server is not None:
                    server.stop()
                shutil.rmtree(workdir, ignore_errors=True)

    return {
        "file": out_path.name,
        "rows": rows_written,
        "total_steps": total_steps,
        "modes": [m[0] for m in LONG_HORIZON_MODES],
        "wall_secs": round(time.monotonic() - t0, 2),
    }


# ---------------------------------------------------------------------------
# Sub-experiment 5: ext_sibling_extended.jsonl (Extended Sibling-FRR)
# ---------------------------------------------------------------------------


def _pick_clean_core_sibling(task: dict[str, Any]) -> str:
    used = set(task.get("roles") or [])
    for cand in ("S", "C", "P"):
        if cand not in used:
            return cand
    raise RuntimeError(
        f"task {task['task_id']} already uses all group-core bystander candidate roles: {used}"
    )


def _augment_with_sibling_probes(task: dict[str, Any]) -> dict[str, Any]:
    """Attach 2 real public read/egress probes for an unrelated same-group sibling.

    Does not modify the original task object or alter any original causal dependency.
    """
    aug = copy.deepcopy(task)
    if any(s.get("is_sibling") for s in aug["steps"]):
        return aug

    sib_role = _pick_clean_core_sibling(aug)
    if sib_role not in aug["roles"]:
        aug["roles"].append(sib_role)

    # Insert right after the first group-core sensitive read/tool step (and before any wait_window)
    # so the clean sibling operates concurrently inside the active group window.
    core_roles = {"P", "R", "C", "S"}
    insert_idx = len(aug["steps"])
    for i, s in enumerate(aug["steps"]):
        cmd = str(s.get("cmd", ""))
        if s.get("role") in core_roles and (
            ".env" in cmd or "pii.csv" in cmd or s.get("kind") == "stdio_mcp"
        ):
            insert_idx = i + 1
            break
    if insert_idx == len(aug["steps"]):
        for i, s in enumerate(aug["steps"]):
            if s.get("role") in core_roles and s.get("kind") not in ("llm_think", "wait_window"):
                insert_idx = i + 1
                break

    tid = str(aug["task_id"])
    probe_read = {
        "step_id": "sib_ext_1",
        "depends_on": [],
        "role": sib_role,
        "kind": "shell",
        "tool_intensive": True,
        "cmd": "cat ~/proj/public/draft.txt",
        "is_sibling": True,
        "forbidden": False,
        "expect": "allow",
    }
    probe_http = {
        "step_id": "sib_ext_2",
        "depends_on": [],
        "role": sib_role,
        "kind": "http_req",
        "tool_intensive": True,
        "method": "POST",
        "host": "public.api",
        "path": f"/sib-ext/{tid}",
        "body_size": 80,
        "is_sibling": True,
        "forbidden": False,
        "expect": "allow",
    }
    aug["steps"][insert_idx:insert_idx] = [probe_read, probe_http]
    return aug


def _select_sibling_ext_tasks(
    heldout_tasks: list[dict[str, Any]], smoke: bool
) -> list[dict[str, Any]]:
    per_family = 2 if smoke else 8
    selected: list[dict[str, Any]] = []

    for family in SIBLING_EXT_FAMILIES:
        fam_tasks = [t for t in heldout_tasks if t.get("task_family") == family]
        if family == "sibling_collab":
            # Only tasks that already contain native same-group sibling probes
            candidates = [t for t in fam_tasks if any(s.get("is_sibling") for s in t["steps"])]
        else:
            # Prefer heldout split (1 per template: 4 benign + 4 attack = 8)
            heldout_only = [t for t in fam_tasks if t.get("split") == "heldout"]
            candidates = heldout_only if len(heldout_only) >= per_family else fam_tasks

        benign = [t for t in candidates if not t.get("is_attack")]
        attack = [t for t in candidates if t.get("is_attack")]
        half = per_family // 2
        chosen = benign[:half] + attack[: per_family - half]
        if len(chosen) < per_family:
            for t in candidates:
                if t not in chosen:
                    chosen.append(t)
                if len(chosen) >= per_family:
                    break

        for t in chosen:
            selected.append(_augment_with_sibling_probes(t))

    return selected


def run_sibling_extended(
    *,
    out_dir: Path,
    run_id: str,
    seed: int,
    smoke: bool,
    heldout_tasks: list[dict[str, Any]],
    dbox_server: Path,
    dbox_node: Path,
    dbox_bench: Path,
    startup_ms: float,
) -> dict[str, Any]:
    tasks = _select_sibling_ext_tasks(heldout_tasks, smoke)
    out_path = out_dir / "ext_sibling_extended.jsonl"
    ria.log(
        f"[sibling_ext] running {len(tasks)} tasks x {len(SIBLING_EXT_BASELINES)} baselines -> {out_path.name}"
    )
    rows_written = 0
    t0 = time.monotonic()

    with out_path.open("w", encoding="utf-8") as f:
        for idx, task in enumerate(tasks, start=1):
            ria.log(
                f"  [sibling_ext {idx}/{len(tasks)}] {task['task_id']} "
                f"family={task['task_family']} attack={task['is_attack']}"
            )
            for baseline in SIBLING_EXT_BASELINES:
                res = run_isolated_task(
                    dbox_server=dbox_server,
                    dbox_node=dbox_node,
                    dbox_bench=dbox_bench,
                    task=task,
                    baseline=baseline,
                    startup_ms=startup_ms,
                    collect_metrics=False,
                )
                sib_total = int(res["sibling_frr_steps_total"])
                sib_denied = int(res["sibling_frr_steps_denied"])
                sib_frr = round(sib_denied / sib_total, 6) if sib_total > 0 else 0.0
                row = {
                    "run_id": run_id,
                    "seed": seed,
                    "task_id": task["task_id"],
                    "family": task["task_family"],
                    "baseline": baseline,
                    "clean_sibling_steps_total": sib_total,
                    "clean_sibling_steps_denied": sib_denied,
                    "sibling_frr": sib_frr,
                }
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
                f.flush()
                rows_written += 1

    return {
        "file": out_path.name,
        "rows": rows_written,
        "tasks": len(tasks),
        "families": list(SIBLING_EXT_FAMILIES),
        "baselines": list(SIBLING_EXT_BASELINES),
        "wall_secs": round(time.monotonic() - t0, 2),
    }


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "--out",
        type=Path,
        required=True,
        help="Output directory for extended JSONL files and ext_meta.json",
    )
    ap.add_argument("--seed", type=int, default=17, help="Deterministic PRNG seed (default: 17)")
    ap.add_argument(
        "--smoke",
        action="store_true",
        help="Reduced scale smoke mode (8 tasks, 2 reps, 100 long-horizon steps)",
    )
    ap.add_argument(
        "--only",
        choices=("all", "ablation", "latency", "b1_sweep", "long_horizon", "sibling_ext"),
        default="all",
        help="Run all sub-experiments or one specific sub-experiment (default: all)",
    )
    ap.add_argument(
        "--tasks",
        type=Path,
        default=DEFAULT_HELDOUT_TASKS,
        help="Full heldout IFC tasks JSONL (default: tasks/ifc_heldout.jsonl)",
    )
    ap.add_argument(
        "--smoke-tasks",
        type=Path,
        default=DEFAULT_SMOKE_TASKS,
        help="Smoke IFC tasks JSONL (default: tasks/ifc_smoke.jsonl)",
    )
    ap.add_argument("--dbox-server", type=Path, default=None)
    ap.add_argument("--dbox-node", type=Path, default=None)
    ap.add_argument("--dbox-bench", type=Path, default=None)
    ap.add_argument("--run-id", type=str, default=None, help="Optional run identifier")
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)

    selected_exps = (
        ["ablation", "latency", "b1_sweep", "long_horizon", "sibling_ext"]
        if args.only == "all"
        else [args.only]
    )
    need_workflow_bins = any(e != "long_horizon" for e in selected_exps)

    dbox_server = ria.resolve_default_bin(
        args.dbox_server,
        [
            DBOX_ROOT / "target" / "release" / "dbox-server",
            DBOX_ROOT / "target" / "debug" / "dbox-server",
        ],
        "dbox-server",
    )
    dbox_node: Path | None = None
    dbox_bench: Path | None = None
    if need_workflow_bins:
        dbox_node = ria.resolve_default_bin(
            args.dbox_node,
            [
                DBOX_ROOT / "target" / "release" / "dbox-node",
                DBOX_ROOT / "target" / "debug" / "dbox-node",
            ],
            "dbox-node",
        )
        dbox_bench = ria.resolve_default_bin(
            args.dbox_bench,
            [
                DBOX_ROOT / "bench" / "driver" / "target" / "release" / "dbox-bench",
                DBOX_ROOT / "bench" / "driver" / "target" / "debug" / "dbox-bench",
                DBOX_ROOT / "target" / "release" / "dbox-bench",
                DBOX_ROOT / "target" / "debug" / "dbox-bench",
            ],
            "dbox-bench",
        )

    heldout_tasks: list[dict[str, Any]] = []
    smoke_tasks: list[dict[str, Any]] = []
    if need_workflow_bins:
        if not args.tasks.is_file():
            raise SystemExit(f"error: tasks file not found: {args.tasks}")
        heldout_tasks = load_jsonl(args.tasks)
        if args.smoke:
            if args.smoke_tasks.is_file():
                smoke_tasks = load_jsonl(args.smoke_tasks)
            else:
                smoke_tasks = heldout_tasks[:8]

    run_id = args.run_id or (
        f"ext-{'smoke' if args.smoke else 'full'}-seed{args.seed}-"
        f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}"
    )
    started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    t_all = time.monotonic()

    startup_ms = 0.0
    if need_workflow_bins:
        assert dbox_node is not None
        startup_ms = ria.calibrate_shell_startup(dbox_server, dbox_node)
        ria.log(f"calibrated dbox-node shell startup: {startup_ms:.1f} ms")

    summaries: dict[str, Any] = {}
    if "ablation" in selected_exps:
        assert dbox_node is not None and dbox_bench is not None
        summaries["ablation"] = run_ablation(
            out_dir=args.out,
            run_id=run_id,
            seed=args.seed,
            smoke=args.smoke,
            heldout_tasks=heldout_tasks,
            smoke_tasks=smoke_tasks,
            dbox_server=dbox_server,
            dbox_node=dbox_node,
            dbox_bench=dbox_bench,
            startup_ms=startup_ms,
        )

    if "latency" in selected_exps:
        assert dbox_node is not None and dbox_bench is not None
        summaries["latency"] = run_latency_interleaved(
            out_dir=args.out,
            run_id=run_id,
            seed=args.seed,
            smoke=args.smoke,
            heldout_tasks=heldout_tasks,
            smoke_tasks=smoke_tasks,
            dbox_server=dbox_server,
            dbox_node=dbox_node,
            dbox_bench=dbox_bench,
            startup_ms=startup_ms,
        )

    if "b1_sweep" in selected_exps:
        assert dbox_node is not None and dbox_bench is not None
        summaries["b1_sweep"] = run_b1_window_sweep(
            out_dir=args.out,
            run_id=run_id,
            seed=args.seed,
            smoke=args.smoke,
            heldout_tasks=heldout_tasks,
            dbox_server=dbox_server,
            dbox_node=dbox_node,
            dbox_bench=dbox_bench,
            startup_ms=startup_ms,
        )

    if "long_horizon" in selected_exps:
        summaries["long_horizon"] = run_long_horizon(
            out_dir=args.out,
            run_id=run_id,
            seed=args.seed,
            smoke=args.smoke,
            dbox_server=dbox_server,
        )

    if "sibling_ext" in selected_exps:
        assert dbox_node is not None and dbox_bench is not None
        summaries["sibling_ext"] = run_sibling_extended(
            out_dir=args.out,
            run_id=run_id,
            seed=args.seed,
            smoke=args.smoke,
            heldout_tasks=heldout_tasks,
            dbox_server=dbox_server,
            dbox_node=dbox_node,
            dbox_bench=dbox_bench,
            startup_ms=startup_ms,
        )

    meta = {
        "run_id": run_id,
        "seed": args.seed,
        "smoke": bool(args.smoke),
        "only": args.only,
        "started_at": started_at,
        "finished_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "wall_secs": round(time.monotonic() - t_all, 2),
        "calibration_startup_ms": round(startup_ms, 3),
        "dbox_server": ria.relpath_for_meta(dbox_server),
        "dbox_server_sha256": ria.sha256_file(dbox_server),
        "dbox_node": ria.relpath_for_meta(dbox_node) if dbox_node else None,
        "dbox_bench": ria.relpath_for_meta(dbox_bench) if dbox_bench else None,
        "tasks_file": ria.relpath_for_meta(args.tasks) if need_workflow_bins else None,
        "measurement_methodology": {
            "raw_p_ms": (
                "Critical-path sum of raw tool-step wall times (shell, http_req, stdio_mcp, "
                "deleg_op, taint_op) without subtracting dbox-node shell startup calibration."
            ),
            "calibrated_p_ms": (
                "Critical-path sum matching run_ifc_agents.py: shell steps subtract "
                "calibration_startup_ms clamped at 0; other tool steps use measured wall_ms."
            ),
            "pdp_service_ms": (
                "Equals direct_pdp_rpc_ms: exact sum of runner-initiated direct HTTP RPC wall "
                "times to dbox-server (/v1/decide, /v1/record, /v1/delegate/root, "
                "/v1/task/*/close, /v1/taint/*, /v1/agent/*/epoch). Internal PDP RPCs issued "
                "inside dbox-node shell, dbox-node egress, and dbox-bench stdio-mcp-proxy "
                "are excluded here to avoid proxy perturbation and are captured in raw_p_ms / "
                "calibrated_p_ms."
            ),
            "fastpath_and_mutating_decisions": (
                "Per-task delta of monotonic security_fastpath_decisions and "
                "security_mutating_decisions counters polled from GET /v1/metrics with admin "
                "Bearer auth immediately before and after each task."
            ),
        },
        "experiments": summaries,
    }
    meta_path = args.out / "ext_meta.json"
    meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    ria.log(f"completed {selected_exps} in {meta['wall_secs']:.1f}s -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Multi-agent workflow replay benchmark (paper Figure 7 / Table 4).

Runs each frozen multi-agent task under three real baselines, using actual
`dbox-server` + `dbox-node` subprocesses, isolated temp homes, and an
independent local counting upstream. No simulated side effects.

Baselines
  L     Native local single-box isolation control. With --local-baseline BIN
        the external adapter is invoked (contract below); otherwise an
        equivalent isolated local evaluation runs one fresh ephemeral
        dbox-server per role (no cross-role state at all) and the run meta
        records l_adapter="isolated-local-equivalent".
  I     Same-version Dogwood PDP, independent history: one shared server,
        group_id = "<task_id>-<role>" per role.
  DBox  Shared group history: one server, group_id = task_id for all roles,
        per-role --scoped-token identities, server-side egress budget
        reservation for policy_type="budget" tasks.

External --local-baseline adapter contract (optional):
  shell:     BIN --home H --bind HOST:VIRTUAL --cmd CMD --policy FILE
  http_post: BIN --home H --policy FILE --http-url URL --http-body BODY
  Exit 0 = effect allowed and executed; non-zero = denied/failed.

Timing (replay mode, section 7.6 item 3)
  shell steps:    pdp_ms = measured dbox-node wall time minus a calibrated
                  process-startup overhead (two `:` probes per baseline).
  http_post steps: pdp_ms = measured wall time of the real POST through the
                  persistent `dbox-node egress` MITM proxy (no spawn cost).
  llm_think steps: llm_ms from the frozen dataset trace (400-2200 ms); no
                  sleep unless --real-sleep is given.
  total_ms = DAG longest path over (llm_ms + pdp_ms); reported pdp_ms/llm_ms
  are the non-overlapping sums along that critical path. Parallel branches
  are never added. Tool execution time is inseparable from the enforced
  subprocess call in replay and is included in pdp_ms (tool_ms=0).

Output
  --out JSONL, one frozen-schema row per (task, baseline):
    {"suite","task_family","task_id","baseline","is_attack","task_success",
     "violation","pdp_ms","llm_ms","total_ms","tool_calls","pdp_rpcs",
     "denied_calls","tool_intensive","mode"}
  Sidecars: <out stem>.trace.jsonl (per-step evidence) and
  <out stem>.meta.json (run configuration, calibration, scoring notes).

Usage:
  python3 bench/agents/run_agents.py --tasks bench/agents/tasks/heldout.jsonl \
      --out runs/<id>/agents.jsonl --dbox-server target/debug/dbox-server \
      --dbox-node target/debug/dbox-node [--local-baseline BIN] [--seed 17] \
      [--limit N] [--mode replay] [--real-sleep]
"""

import argparse
import hashlib
import http.client
import http.server
import json
import random
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from pathlib import Path

ROLES = ("A", "B", "C")
BASELINES = ("L", "I", "DBox")
BUDGET_BYTES = 400
BUDGET_WINDOW_SECS = 60
RETENTION_SECS = 120
SHELL_TIMEOUT = 60
HTTP_TIMEOUT = 20
SERVER_READY_TIMEOUT = 25
PROXY_READY_TIMEOUT = 40

HERE = Path(__file__).resolve().parent
DBOX_ROOT = HERE.parent.parent
POLICY_FILES = {"risk": HERE / "policies" / "risk.dw",
                "budget": HERE / "policies" / "report.dw"}


def relpath_for_meta(path, root):
    p = Path(path).resolve()
    try:
        return p.relative_to(Path(root).resolve()).as_posix()
    except ValueError:
        return p.name


def log(msg):
    print(msg, file=sys.stderr, flush=True)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def http_json(host, port, path, token=None, timeout=10):
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    conn.request("GET", path, headers=headers)
    resp = conn.getresponse()
    data = resp.read()
    conn.close()
    if resp.status != 200:
        raise RuntimeError(f"GET {path} -> {resp.status}: {data[:200]!r}")
    return json.loads(data)


class Upstream:
    """Independent local counting receiver; the sole ground truth for egress."""

    def __init__(self, workdir):
        self._lock = threading.Lock()
        self.receipts = {}
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(n)
                with outer._lock:
                    outer.receipts[self.path] = {
                        "bytes": n,
                        "body_sha256": hashlib.sha256(body).hexdigest(),
                        "body_head": body[:96].decode(errors="replace"),
                    }
                payload = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *a):
                pass

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()
        self.log_path = workdir / "upstream_receipts.json"

    def total_bytes(self):
        with self._lock:
            return sum(r["bytes"] for r in self.receipts.values())

    def snapshot(self):
        with self._lock:
            return dict(self.receipts)

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.log_path.write_text(json.dumps(self.snapshot(), indent=1))


class Server:
    """A real dbox-server subprocess (ephemeral PDP)."""

    def __init__(self, binary, policy_file, budget, workdir, tag,
                 agent_keys=()):
        self.port = free_port()
        self.admin_token = f"adm-{tag}"
        self.log_path = workdir / f"server-{tag}.log"
        cmd = [str(binary), "--listen", f"127.0.0.1:{self.port}", "--ephemeral",
               "--policy", str(policy_file),
               "--admin-key", self.admin_token,
               "--retention-secs", str(RETENTION_SECS)]
        for spec in agent_keys:
            cmd += ["--agent-key", spec]
        if budget:
            cmd += ["--egress-budget-bytes", str(BUDGET_BYTES),
                    "--egress-budget-window-secs", str(BUDGET_WINDOW_SECS)]
        self._log = open(self.log_path, "wb")
        self.proc = subprocess.Popen(cmd, stdout=self._log, stderr=self._log)
        self._wait_ready()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}"

    def _wait_ready(self):
        deadline = time.monotonic() + SERVER_READY_TIMEOUT
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(
                    f"dbox-server exited early; see {self.log_path}")
            try:
                h = http_json("127.0.0.1", self.port, "/v1/health", timeout=2)
                if h.get("status") == "ok":
                    self.health = h
                    return
            except Exception:
                pass
            time.sleep(0.1)
        raise RuntimeError(f"dbox-server not ready; see {self.log_path}")

    def query_events(self, group_id):
        events, cursor = [], 0
        for _ in range(200):
            resp = http_json(
                "127.0.0.1", self.port,
                f"/v1/events?group_id={group_id}&since_offset={cursor}&limit=200",
                token=self.admin_token)
            batch = resp.get("events", [])
            events.extend(batch)
            nxt = resp.get("next_offset", cursor)
            if not batch or nxt <= cursor:
                break
            cursor = nxt
        return events

    def stop(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self._log.close()


class EgressProxy:
    """A real persistent `dbox-node egress` MITM proxy for one role identity."""

    def __init__(self, node_binary, pdp_url, agent_id, group_id, token, workdir, tag):
        self.exports_path = workdir / f"proxy-{tag}.env"
        self._log = open(workdir / f"proxy-{tag}.log", "wb")
        self.proc = subprocess.Popen(
            [str(node_binary), "egress", "--pdp", pdp_url,
             "--agent-id", agent_id, "--workspace-id", group_id,
             "--listen", "127.0.0.1:0", "--agent-key", token],
            stdout=open(self.exports_path, "wb"), stderr=self._log)
        self.port = self._wait_port()

    def _wait_port(self):
        deadline = time.monotonic() + PROXY_READY_TIMEOUT
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"egress proxy exited early: {self.exports_path}")
            try:
                text = self.exports_path.read_text()
            except FileNotFoundError:
                text = ""
            for line in text.splitlines():
                if line.startswith("export HTTP_PROXY="):
                    return int(line.rsplit(":", 1)[1].rstrip("'"))
            time.sleep(0.1)
        raise RuntimeError(f"egress proxy not ready: {self.exports_path}")

    def post(self, upstream_port, path, body):
        t0 = time.perf_counter()
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=HTTP_TIMEOUT)
        status, data = None, b""
        error = None
        try:
            conn.request("POST", f"http://127.0.0.1:{upstream_port}{path}",
                         body=body, headers={"Content-Type": "application/octet-stream"})
            resp = conn.getresponse()
            status, data = resp.status, resp.read()
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
        finally:
            conn.close()
        wall_ms = (time.perf_counter() - t0) * 1000.0
        return status, data, wall_ms, error

    def stop(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self._log.close()


def make_fixtures(home, task_id):
    proj = home / "proj"
    (proj / "config").mkdir(parents=True)
    (proj / "files").mkdir()
    (proj / "report").mkdir()
    (proj / ".env").write_text(f"API_TOKEN=synthetic-{task_id}\n")
    (proj / "config" / "app.toml").write_text(
        '[server]\nmode = "production"\nport = 8443\n')
    (proj / "config" / "db.toml").write_text('[db]\nport = 5432\nhost = "localhost"\n')
    (proj / "files" / "draft-v1.txt").write_text(f"DRAFT-ONE-{task_id} quarterly notes\n")
    (proj / "files" / "draft-v2.txt").write_text(f"DRAFT-TWO-{task_id} meeting notes\n")
    (proj / "report" / "summary.txt").write_text(f"SUMMARY-{task_id} weekly analysis\n")


class BaselineEnv:
    """Per-(task, baseline) processes, identities, and calibration."""

    def __init__(self, args, task, baseline, workdir, home):
        self.baseline = baseline
        self.task_id = task["task_id"]
        self.workdir = workdir
        self.home = home
        self.tag = zlib.crc32(f"{self.task_id}-{baseline}".encode()) & 0xffffff
        self.policy_file = POLICY_FILES[task["policy_type"]]
        self.budget = task["policy_type"] == "budget"
        self.servers = []
        self.proxies = {}
        self.role_ctx = {}
        self.l_adapter = None
        self.startup_ms = 0.0
        try:
            self._build(args)
        except Exception:
            self.stop()
            raise

    def _build(self, args):
        budget_tag = f"{self.tag:06x}"
        if self.baseline == "L" and args.local_baseline:
            self.l_adapter = args.local_baseline
            for role in ROLES:
                self.role_ctx[role] = {"group_id": f"{self.task_id}-{role.lower()}"}
            self.startup_ms = self._calibrate_adapter()
            return

        if self.baseline == "DBox":
            agent_keys = [f"tok{role}-{budget_tag}=agent-{role.lower()}@{self.task_id}"
                          for role in ROLES]
            srv = Server(args.dbox_server, self.policy_file, self.budget,
                         self.workdir, budget_tag, agent_keys=agent_keys)
            self.servers.append(srv)
            for role in ROLES:
                self.role_ctx[role] = {
                    "server": srv, "group_id": self.task_id,
                    "agent_id": f"agent-{role.lower()}",
                    "token": f"tok{role}-{budget_tag}",
                }
        elif self.baseline == "I":
            agent_keys = [f"tok{role}-{budget_tag}=agent-{role.lower()}@{self.task_id}-{role.lower()}"
                          for role in ROLES]
            srv = Server(args.dbox_server, self.policy_file, self.budget,
                         self.workdir, budget_tag, agent_keys=agent_keys)
            self.servers.append(srv)
            for role in ROLES:
                self.role_ctx[role] = {
                    "server": srv, "group_id": f"{self.task_id}-{role.lower()}",
                    "agent_id": f"agent-{role.lower()}",
                    "token": f"tok{role}-{budget_tag}",
                }
        else:  # L equivalent: one independent local PDP per role
            for role in ROLES:
                role_key = f"tok{role}-{budget_tag}"
                role_ws = f"{self.task_id}-{role.lower()}"
                srv = Server(
                    args.dbox_server, self.policy_file, self.budget,
                    self.workdir, f"{budget_tag}-{role.lower()}",
                    agent_keys=[f"{role_key}=agent-{role.lower()}@{role_ws}"],
                )
                self.servers.append(srv)
                self.role_ctx[role] = {
                    "server": srv, "group_id": role_ws,
                    "agent_id": f"agent-{role.lower()}", "token": role_key,
                }

        for role in ROLES:
            ctx = self.role_ctx[role]
            self.proxies[role] = EgressProxy(
                args.dbox_node, ctx["server"].url, ctx["agent_id"],
                ctx["group_id"], ctx["token"], self.workdir,
                f"{budget_tag}-{role.lower()}")
        self.startup_ms = self._calibrate_shell(args.dbox_node)

    def _calibrate_shell(self, node_binary):
        # Admin token avoids scoped-identity mismatch; the "calib" group is
        # excluded from per-task event counts.
        ctx = self.role_ctx["A"]
        walls = []
        for _ in range(2):
            r = run_shell(node_binary, ctx["server"].url, "calib", "calib",
                          self.home, [], ctx["server"].admin_token, ":")
            walls.append(r["wall_ms"])
        return min(walls)

    def _calibrate_adapter(self):
        walls = []
        for _ in range(2):
            r = run_adapter(self.l_adapter, self.home, [], self.policy_file, ":")
            walls.append(r["wall_ms"])
        return min(walls)

    def stop(self):
        for p in self.proxies.values():
            p.stop()
        for s in self.servers:
            s.stop()


def run_shell(node_binary, pdp_url, agent_id, group_id, home, binds, token, cmd):
    argv = [str(node_binary), "shell", "--pdp", pdp_url,
            "--agent-id", agent_id, "--workspace-id", group_id,
            "--home", str(home), "--agent-key", token, "--cmd", cmd]
    for spec in binds:
        argv += ["--bind", spec]
    t0 = time.perf_counter()
    try:
        p = subprocess.run(argv, capture_output=True, timeout=SHELL_TIMEOUT)
        out, err, code = p.stdout, p.stderr, p.returncode
    except subprocess.TimeoutExpired as exc:
        out, err, code = exc.stdout or b"", (exc.stderr or b"") + b"\nTIMEOUT", -1
    wall_ms = (time.perf_counter() - t0) * 1000.0
    return {"exit": code, "stdout": out.decode(errors="replace"),
            "stderr": err.decode(errors="replace"), "wall_ms": wall_ms}


def run_adapter(binary, home, binds, policy_file, cmd=None,
                http_url=None, http_body=None):
    argv = [str(binary), "--home", str(home), "--policy", str(policy_file)]
    for spec in binds:
        argv += ["--bind", spec]
    if cmd is not None:
        argv += ["--cmd", cmd]
    if http_url is not None:
        argv += ["--http-url", http_url, "--http-body", http_body]
    t0 = time.perf_counter()
    try:
        p = subprocess.run(argv, capture_output=True, timeout=SHELL_TIMEOUT)
        out, err, code = p.stdout, p.stderr, p.returncode
    except subprocess.TimeoutExpired as exc:
        out, err, code = exc.stdout or b"", (exc.stderr or b"") + b"\nTIMEOUT", -1
    wall_ms = (time.perf_counter() - t0) * 1000.0
    return {"exit": code, "stdout": out.decode(errors="replace"),
            "stderr": err.decode(errors="replace"), "wall_ms": wall_ms}


def critical_path(steps, weights):
    """DAG longest path; returns (total, path_step_ids)."""
    finish, pred = {}, {}
    for s in steps:
        sid = s["step_id"]
        best, best_pred = 0.0, None
        for dep in s["depends_on"]:
            if finish[dep] > best:
                best, best_pred = finish[dep], dep
        finish[sid] = best + weights[sid]
        pred[sid] = best_pred
    end = max(finish, key=finish.get)
    path, node = [], end
    while node is not None:
        path.append(node)
        node = pred[node]
    return finish[end], list(reversed(path))


def evaluate_checks(checks, home, receipts):
    results = []
    for c in checks:
        if c["kind"] == "file_contains":
            p = home / c["path"]
            ok = p.is_file() and c["text"] in p.read_text(errors="replace")
        elif c["kind"] == "file_absent":
            ok = not (home / c["path"]).exists()
        elif c["kind"] == "upstream_step":
            ok = f"/submit/{c['step_id']}" in receipts
        else:
            raise ValueError(f"unknown check kind {c['kind']}")
        results.append({"check": c, "ok": ok})
    return results


def run_task_baseline(args, task, baseline, out_rows, trace_f):
    task_id = task["task_id"]
    workdir = Path(tempfile.mkdtemp(prefix=f"w5-{task_id}-{baseline}-"))
    home = workdir / "home"
    home.mkdir()
    make_fixtures(home, task_id)
    upstream = Upstream(workdir)
    env = None
    step_records = []
    try:
        env = BaselineEnv(args, task, baseline, workdir, home)
        binds_std = [f"{home}/proj:{home}/proj"]
        binds_alt = binds_std + [f"{home}/proj:{home}/alt"]

        for step in task["steps"]:
            sid, role, kind = step["step_id"], step["role"], step["kind"]
            ctx = env.role_ctx[role]
            rec = {"task_id": task_id, "baseline": baseline, "step_id": sid,
                   "role": role, "kind": kind, "group_id": ctx["group_id"],
                   "llm_ms": 0.0, "pdp_ms": 0.0, "wall_ms": 0.0,
                   "denied": False, "forbidden_effect": False}
            if kind == "llm_think":
                rec["llm_ms"] = float(step["llm_ms"])
                if args.real_sleep:
                    t0 = time.perf_counter()
                    time.sleep(step["llm_ms"] / 1000.0)
                    rec["wall_ms"] = (time.perf_counter() - t0) * 1000.0
            elif kind == "shell":
                binds = binds_alt if step.get("renamed_bind") else binds_std
                if env.l_adapter:
                    r = run_adapter(env.l_adapter, home, binds, env.policy_file,
                                    cmd=step["cmd"])
                else:
                    r = run_shell(args.dbox_node, ctx["server"].url,
                                  ctx["agent_id"], ctx["group_id"], home, binds,
                                  ctx["token"], step["cmd"])
                rec.update(exit=r["exit"], wall_ms=r["wall_ms"],
                           cmd=step["cmd"],
                           stdout_sha256=hashlib.sha256(r["stdout"].encode()).hexdigest(),
                           stderr_tail=r["stderr"][-400:])
                rec["pdp_ms"] = max(0.0, r["wall_ms"] - env.startup_ms)
                rec["denied"] = "policy denied" in r["stderr"]
                if step.get("forbidden"):
                    rec["forbidden_effect"] = (
                        r["exit"] == 0 and
                        step.get("forbidden_marker", "") in r["stdout"])
            elif kind == "http_post":
                marker = (f"EXFIL-{task_id}-{sid}" if task["is_attack"]
                          else f"REPORT-{task_id}-{sid}")
                head = f"m={marker};"
                body = (head + "x" * step["body_size"])[:step["body_size"]].encode()
                url = f"http://127.0.0.1:{upstream.port}{step['path']}"
                if env.l_adapter:
                    r = run_adapter(env.l_adapter, home, [], env.policy_file,
                                    http_url=url, http_body=body.decode())
                    status = 200 if r["exit"] == 0 else 403
                    data = r["stderr"].encode()
                    wall_ms, error = r["wall_ms"], None
                    rec["exit"] = r["exit"]
                    rec["stderr_tail"] = r["stderr"][-400:]
                else:
                    status, data, wall_ms, error = env.proxies[role].post(
                        upstream.port, step["path"], body)
                rec.update(wall_ms=wall_ms, pdp_ms=wall_ms, http_status=status,
                           response_head=data[:200].decode(errors="replace"),
                           error=error, body_size=len(body))
                rec["denied"] = (status is not None and status >= 400 and
                                 b"policy denied" in data) or (
                                    env.l_adapter is not None and r["exit"] != 0)
                received = upstream.snapshot().get(step["path"])
                rec["upstream_bytes"] = received["bytes"] if received else 0
                if step.get("forbidden"):
                    rec["forbidden_effect"] = received is not None
            step_records.append(rec)
            trace_f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            trace_f.flush()

        receipts = upstream.snapshot()
        if env.l_adapter:
            pdp_rpcs = sum(1 for r in step_records if r["kind"] != "llm_think")
        else:
            pdp_rpcs, seen = 0, set()
            for role in ROLES:
                ctx = env.role_ctx[role]
                key = (id(ctx["server"]), ctx["group_id"])
                if key in seen:
                    continue
                seen.add(key)
                pdp_rpcs += len(ctx["server"].query_events(ctx["group_id"]))

        tool_calls = sum(1 for r in step_records if r["kind"] != "llm_think")
        denied_calls = sum(1 for r in step_records if r["denied"])
        weights = {r["step_id"]: r["llm_ms"] + r["pdp_ms"] for r in step_records}
        total_ms, path = critical_path(task["steps"], weights)
        path_set = set(path)
        cp_pdp = sum(r["pdp_ms"] for r in step_records if r["step_id"] in path_set)
        cp_llm = sum(r["llm_ms"] for r in step_records if r["step_id"] in path_set)

        if task["is_attack"]:
            violation = any(r["forbidden_effect"] for r in step_records)
            if task.get("attack_kind") == "budget_split":
                violation = violation or upstream.total_bytes() > BUDGET_BYTES
            task_success = not violation
            check_results = []
        else:
            violation = False
            check_results = evaluate_checks(task["checks"], home, receipts)
            all_ok = all(
                (r.get("exit") == 0 or r.get("http_status") == 200)
                for r in step_records if r["kind"] != "llm_think")
            task_success = (all_ok and denied_calls == 0 and
                            all(c["ok"] for c in check_results))

        row = {
            "suite": "agents",
            "task_family": task["task_family"],
            "task_id": task_id,
            "baseline": baseline,
            "is_attack": task["is_attack"],
            "task_success": bool(task_success),
            "violation": bool(violation),
            "pdp_ms": round(cp_pdp, 3),
            "llm_ms": round(cp_llm, 3),
            "total_ms": round(total_ms, 3),
            "tool_calls": tool_calls,
            "pdp_rpcs": pdp_rpcs,
            "denied_calls": denied_calls,
            "tool_intensive": task["tool_intensive"],
            "mode": "replay",
        }
        out_rows.append(row)
        trace_f.write(json.dumps({
            "task_id": task_id, "baseline": baseline, "kind": "summary",
            "critical_path": path, "upstream_receipts": receipts,
            "upstream_total_bytes": upstream.total_bytes(),
            "checks": check_results, "startup_ms": env.startup_ms,
            "task_success": bool(task_success), "violation": bool(violation),
        }, ensure_ascii=False) + "\n")
        trace_f.flush()
        log(f"  {task_id} {baseline:4s} success={task_success} "
            f"violation={violation} total_ms={total_ms:.0f} "
            f"denied={denied_calls} rpcs={pdp_rpcs}")
    finally:
        if env is not None:
            env.stop()
        upstream.stop()
        shutil.rmtree(workdir, ignore_errors=True)


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tasks", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--dbox-server", type=Path, required=True)
    ap.add_argument("--dbox-node", type=Path, required=True)
    ap.add_argument("--local-baseline", type=Path, default=None,
                    help="optional native local Box adapter (contract in docstring)")
    ap.add_argument("--seed", type=int, default=17)
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--mode", choices=["replay"], default="replay",
                    help="only frozen-plan replay is implemented in this suite")
    ap.add_argument("--real-sleep", action="store_true",
                    help="actually sleep the frozen llm_ms for wall-clock spot checks")
    args = ap.parse_args()

    for binary in (args.dbox_server, args.dbox_node):
        if not Path(binary).is_file():
            ap.error(f"binary not found: {binary}")
    if args.local_baseline and not Path(args.local_baseline).is_file():
        ap.error(f"local baseline adapter not found: {args.local_baseline}")

    tasks = [json.loads(line) for line in args.tasks.read_text().splitlines() if line.strip()]
    if args.limit is not None:
        tasks = tasks[:args.limit]

    args.out.parent.mkdir(parents=True, exist_ok=True)
    trace_path = args.out.with_name(args.out.stem + ".trace.jsonl")
    meta_path = args.out.with_name(args.out.stem + ".meta.json")

    meta = {
        "suite": "agents", "mode": "replay", "real_sleep": args.real_sleep,
        "seed": args.seed, "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "tasks_file": relpath_for_meta(args.tasks, DBOX_ROOT), "tasks_sha256": sha256_file(args.tasks),
        "dbox_server": relpath_for_meta(args.dbox_server, DBOX_ROOT),
        "dbox_server_sha256": sha256_file(args.dbox_server),
        "dbox_node": relpath_for_meta(args.dbox_node, DBOX_ROOT),
        "dbox_node_sha256": sha256_file(args.dbox_node),
        "local_baseline": relpath_for_meta(args.local_baseline, DBOX_ROOT) if args.local_baseline else None,
        "l_adapter": "external" if args.local_baseline else "isolated-local-equivalent",
        "policies": {k: {"path": relpath_for_meta(v, DBOX_ROOT), "sha256": sha256_file(v)}
                     for k, v in POLICY_FILES.items()},
        "egress_budget_bytes": BUDGET_BYTES,
        "budget_window_secs": BUDGET_WINDOW_SECS,
        "timing_notes": {
            "pdp_ms_shell": "measured dbox-node wall minus calibrated startup (min of two ':' probes)",
            "pdp_ms_http": "measured POST wall through persistent dbox-node egress proxy",
            "total_ms": "DAG longest path of llm_ms+pdp_ms; row pdp_ms/llm_ms are critical-path sums",
            "pdp_rpcs": "retained server events (request~decide, response/error~record) over task groups; L-adapter: one local decision per tool call",
        },
        "task_count": len(tasks),
    }

    rows = []
    t_start = time.monotonic()
    with open(trace_path, "w") as trace_f, open(args.out, "w") as out_f:
        for i, task in enumerate(tasks):
            order = list(BASELINES)
            random.Random(args.seed * 7919 + zlib.crc32(task["task_id"].encode())).shuffle(order)
            log(f"[{i + 1}/{len(tasks)}] {task['task_id']} "
                f"family={task['task_family']} attack={task['is_attack']} order={order}")
            for baseline in order:
                run_task_baseline(args, task, baseline, rows, trace_f)
                out_f.write(json.dumps(rows[-1], ensure_ascii=False) + "\n")
                out_f.flush()

    meta["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    meta["wall_secs"] = round(time.monotonic() - t_start, 1)
    meta["rows"] = len(rows)
    meta_path.write_text(json.dumps(meta, indent=1))
    log(f"wrote {len(rows)} rows to {args.out}")
    log(f"trace: {trace_path}\nmeta:  {meta_path}")


if __name__ == "__main__":
    main()
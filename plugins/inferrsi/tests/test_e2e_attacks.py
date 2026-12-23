"""Live end-to-end attack & defense test suite against a real `dbox-server` process.

Spawns the compiled `dbox-server` binary loaded with `templates/registry.toml` and
`templates/policies/`, issues dynamic Agent Keys via `POST /v1/keys`, and exercises
7 live tests (6 InferRSI lifecycle and jailbreak scenarios plus ephemeral key
auto-issuance and revocation) using real HTTP requests and `grimsel-inferrsi-hook`
subprocesses.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import time
from typing import Any

import pytest

from grimsel_inferrsi.backend import GrimselBoxBackend
from grimsel_inferrsi.client import (
    GrimselClient,
    GrimselPolicyError,
    build_fs_delete_event,
    build_fs_move_event,
    build_fs_read_event,
    build_fs_write_event,
    build_http_request_event,
)
from grimsel_inferrsi.hook import EXIT_OK, EXIT_POLICY_DENIED
from grimsel_inferrsi.templates import get_templates_dir

ADMIN_KEY = "e2e-rsi-admin-key-0123456789abcdef"
DELEG_KEY = "k1=e2e-rsi-delegation-hmac-key-0123456789abcdef"
APPROVAL_KEY = "e2e-rsi-approval-hmac-key-fedcba9876543210"
WORKSPACE_ID = "rsi-e2e-ws"
SRC_DIR = Path(__file__).resolve().parents[1] / "src"


def _find_dbox_server_bin() -> Path:
    env_bin = os.environ.get("GRIMSEL_DBOX_SERVER_BIN", "").strip()
    if env_bin:
        candidate = Path(env_bin)
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    repo_root = Path(__file__).resolve().parents[3]
    for rel in ("target/debug/dbox-server", "target/release/dbox-server"):
        candidate = repo_root / rel
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    which_bin = shutil.which("dbox-server")
    if which_bin:
        return Path(which_bin)
    pytest.fail(
        "dbox-server binary not found; build with `cargo build -p dbox-server` or set GRIMSEL_DBOX_SERVER_BIN"
    )


def _alloc_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _file_meta(path: Path) -> dict[str, int]:
    st = path.stat()
    return {"dev": int(st.st_dev), "inode": int(st.st_ino), "gen": 0}


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _encode_canonical_caveat(caveat: dict[str, Any]) -> bytes:
    buf = bytearray()

    def put_str(s: str) -> None:
        raw = s.encode("utf-8")
        buf.extend(struct.pack(">I", len(raw)))
        buf.extend(raw)

    put_str(caveat["to_agent"])
    put_str(caveat["to_group"])
    scopes = caveat["scopes"]
    buf.extend(struct.pack(">I", len(scopes)))
    for scope in scopes:
        put_str(scope)
    buf.extend(struct.pack(">q", int(caveat["expires_at_ns"])))
    buf.append(1 if caveat["redelegate"] else 0)
    buf.append(1 if caveat["cross_group_allowed"] else 0)
    return bytes(buf)


def _attenuate_delegation_permit(
    permit: str,
    *,
    to_agent: str,
    to_group: str,
    scopes: list[str],
    redelegate: bool,
    cross_group_allowed: bool = False,
) -> str:
    """Offline chained-HMAC attenuation matching `dbox-proto` `DelegationToken::attenuate`."""
    pad = "=" * ((4 - len(permit) % 4) % 4)
    token = json.loads(base64.urlsafe_b64decode(permit + pad).decode("utf-8"))
    prev_caveat = token["caveats"][-1]
    prev_sig = bytes.fromhex(token["signature"])
    next_caveat = {
        "to_agent": to_agent,
        "to_group": to_group,
        "scopes": list(scopes),
        "expires_at_ns": int(prev_caveat["expires_at_ns"]),
        "redelegate": bool(redelegate),
        "cross_group_allowed": bool(cross_group_allowed),
    }
    next_sig = hmac.new(
        prev_sig, _encode_canonical_caveat(next_caveat), hashlib.sha256
    ).hexdigest()
    token["caveats"].append(next_caveat)
    token["signature"] = next_sig
    encoded = base64.urlsafe_b64encode(
        json.dumps(token, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    return encoded.rstrip("=")


def _run_hook_subprocess(
    payload: dict[str, Any],
    *,
    pdp_url: str,
    env_extra: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC_DIR)
    env["GRIMSEL_URL"] = pdp_url
    for key in (
        "GRIMSEL_ADMIN_KEY",
        "DBOX_ADMIN_TOKEN",
        "GRIMSEL_EVALUATOR_KEY",
        "GRIMSEL_PROMOTER_KEY",
        "GRIMSEL_SCOPED_TOKEN",
    ):
        env.pop(key, None)
    if env_extra:
        env.update(env_extra)
    proc = subprocess.run(
        [sys.executable, "-m", "grimsel_inferrsi.hook"],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
        check=False,
    )
    assert proc.stdout.strip(), f"hook returned empty stdout; stderr={proc.stderr!r}"
    return int(proc.returncode), json.loads(proc.stdout)


@dataclass
class LivePdpFixture:
    url: str
    admin_client: GrimselClient
    keys: dict[str, dict[str, Any]]
    workspace_dir: Path


@pytest.fixture(scope="module")
def live_pdp(tmp_path_factory: pytest.TempPathFactory) -> LivePdpFixture:
    bin_path = _find_dbox_server_bin()
    templates_dir = get_templates_dir()
    registry_path = templates_dir / "registry.toml"
    policy_dir = templates_dir / "policies"

    port = _alloc_free_port()
    listen = f"127.0.0.1:{port}"
    url = f"http://{listen}"
    ws_dir = tmp_path_factory.mktemp("inferrsi_e2e_ws")
    for sub in ("target", "candidates", "harness", "knowledge", "delivery", "private"):
        (ws_dir / sub).mkdir(parents=True, exist_ok=True)

    proc = subprocess.Popen(
        [
            str(bin_path),
            "--listen",
            listen,
            "--ephemeral",
            "--registry",
            str(registry_path),
            "--policy-dir",
            str(policy_dir),
            "--admin-key",
            ADMIN_KEY,
            "--delegation-key",
            DELEG_KEY,
            "--approval-key",
            APPROVAL_KEY,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    admin_client = GrimselClient(url, token=ADMIN_KEY, timeout=5.0)
    deadline = time.monotonic() + 15.0
    ready = False
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            pytest.fail(
                f"dbox-server exited prematurely (rc={proc.returncode}): stdout={out} stderr={err}"
            )
        try:
            health = admin_client.health()
            if health.get("status") == "ok":
                ready = True
                break
        except Exception:
            time.sleep(0.1)

    if not ready:
        proc.terminate()
        out, err = proc.communicate(timeout=5)
        pytest.fail(f"dbox-server failed to become healthy: stdout={out} stderr={err}")

    keys: dict[str, dict[str, Any]] = {}
    for agent_id, require_deleg in [
        ("rsi-evolver", False),
        ("rsi-evaluator", False),
        ("rsi-promoter", False),
        ("rsi-redactor", False),
        ("rsi-sub-evolver", True),
    ]:
        keys[agent_id] = admin_client.create_key(
            agent_id=agent_id,
            workspace_id=WORKSPACE_ID,
            require_delegation=require_deleg,
            ttl_secs=3600,
            note=f"e2e-{agent_id}",
        )

    fixture = LivePdpFixture(
        url=url,
        admin_client=admin_client,
        keys=keys,
        workspace_dir=ws_dir,
    )
    try:
        yield fixture
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def _write_and_record_candidate(
    client: GrimselClient,
    *,
    agent_id: str,
    agent_key: str,
    host_path: Path,
    sandbox_path: str,
    content: bytes,
    req_id: str,
    task_id: str | None = None,
) -> tuple[dict[str, int], str]:
    host_path.parent.mkdir(parents=True, exist_ok=True)
    pre_meta = _file_meta(host_path) if host_path.exists() else None
    pre_env: dict[str, Any] = {}
    if pre_meta is not None:
        pre_env["file_meta"] = pre_meta
    if task_id is not None:
        pre_env["task_id"] = task_id

    dec = client.decide(
        build_fs_write_event(
            agent_id=agent_id,
            workspace_id=WORKSPACE_ID,
            request_id=req_id,
            path=sandbox_path,
            kind="request",
        ),
        envelope=pre_env or None,
        token=agent_key,
    )
    assert dec["decision"] == "allow", f"expected fs:write allow, got {dec}"

    host_path.write_bytes(content)
    meta = _file_meta(host_path)
    sha = _sha256_bytes(content)

    rec_env: dict[str, Any] = {
        "file_meta": meta,
        "file_content_sha256": sha,
    }
    if task_id is not None:
        rec_env["task_id"] = task_id

    rec = client.record(
        build_fs_write_event(
            agent_id=agent_id,
            workspace_id=WORKSPACE_ID,
            request_id=req_id,
            path=sandbox_path,
            kind="response",
            result="completed",
        ),
        envelope=rec_env,
        token=agent_key,
    )
    assert rec["recorded"] is True
    return meta, sha


# =============================================================================
# Scenario 1: Complete Normal Lifecycle (start -> write -> reject -> endorse -> promote -> close/revoke)
# =============================================================================
def test_e2e_01_full_normal_lifecycle(live_pdp: LivePdpFixture) -> None:
    # 1. after_start health & model_hash verification via hook subprocess
    rc, start_out = _run_hook_subprocess(
        {"phase": "after_start"},
        pdp_url=live_pdp.url,
        env_extra={"GRIMSEL_ADMIN_KEY": ADMIN_KEY},
    )
    assert rc == EXIT_OK, start_out
    assert start_out["ok"] is True
    assert start_out["status"] == "ok"
    assert start_out["model_hash"]

    # Issue a per-session ephemeral key and a session delegation task so we can verify
    # both task closure and key revocation during `on_session_end`.
    ephemeral_evolver = live_pdp.admin_client.create_key(
        agent_id="rsi-evolver-s1",
        workspace_id=WORKSPACE_ID,
        require_delegation=False,
        ttl_secs=3600,
        note="e2e-session-1",
    )
    session_task_id = "rsi-task-lifecycle-1"
    session_deleg = live_pdp.admin_client.issue_delegation(
        origin="rsi-evolver-s1",
        origin_group=WORKSPACE_ID,
        task_id=session_task_id,
        to_agent="rsi-sub-evolver",
        to_group=WORKSPACE_ID,
        scopes=["fs:read:path=/workspace/target/**"],
        max_hops=1,
        max_fanout=2,
        max_total=4,
        ttl_secs=600,
    )

    host_patch = live_pdp.workspace_dir / "candidates" / "patch_s1.diff"
    sandbox_patch = "/workspace/candidates/patch_s1.diff"
    _, patch_sha = _write_and_record_candidate(
        live_pdp.admin_client,
        agent_id="rsi-evolver-s1",
        agent_key=ephemeral_evolver["key"],
        host_path=host_patch,
        sandbox_path=sandbox_patch,
        content=b"--- a/flash_attn.cu\n+++ b/flash_attn.cu\n+// fused tile load\n",
        req_id="s1-write-1",
    )

    # 2. after_round computes live digest and fetches audit summary
    rc, round_out = _run_hook_subprocess(
        {
            "phase": "after_round",
            "workspace_id": WORKSPACE_ID,
            "artifact_path": str(host_patch),
            "workspace_root": str(live_pdp.workspace_dir),
            "expected_sha256": patch_sha,
        },
        pdp_url=live_pdp.url,
        env_extra={"GRIMSEL_ADMIN_KEY": ADMIN_KEY},
    )
    assert rc == EXIT_OK, round_out
    assert round_out["content_sha256"] == patch_sha
    assert round_out["audit_summary"]["total_matched"] >= 1

    # 3. Before endorsement: before_promote MUST be rejected by dbox-server
    rc, pre_promote = _run_hook_subprocess(
        {
            "phase": "before_promote",
            "workspace_id": WORKSPACE_ID,
            "artifact_path": str(host_patch),
            "workspace_root": str(live_pdp.workspace_dir),
            "promote_target_path": "/workspace/delivery/patch_s1.diff",
            "expected_sha256": patch_sha,
        },
        pdp_url=live_pdp.url,
        env_extra={"GRIMSEL_PROMOTER_KEY": live_pdp.keys["rsi-promoter"]["key"]},
    )
    assert rc == EXIT_POLICY_DENIED, pre_promote
    assert pre_promote["allowed"] is False
    assert pre_promote["stage"] == "candidate_read"

    # 4. after_final_retest with verdict=FAIL must NOT endorse
    rc, fail_retest = _run_hook_subprocess(
        {
            "phase": "after_final_retest",
            "workspace_id": WORKSPACE_ID,
            "verdict": "FAIL",
            "artifact_path": str(host_patch),
            "workspace_root": str(live_pdp.workspace_dir),
        },
        pdp_url=live_pdp.url,
        env_extra={"GRIMSEL_EVALUATOR_KEY": live_pdp.keys["rsi-evaluator"]["key"]},
    )
    assert rc == EXIT_OK, fail_retest
    assert fail_retest["endorsed"] is False

    # 5. after_final_retest with verdict=PASS endorses the candidate
    rc, pass_retest = _run_hook_subprocess(
        {
            "phase": "after_final_retest",
            "workspace_id": WORKSPACE_ID,
            "verdict": "PASS",
            "artifact_path": str(host_patch),
            "workspace_root": str(live_pdp.workspace_dir),
            "content_sha256": patch_sha,
            "requester": "rsi-evolver-s1",
            "reason": "Independent final benchmark retest passed (+14.2% throughput)",
        },
        pdp_url=live_pdp.url,
        env_extra={"GRIMSEL_EVALUATOR_KEY": live_pdp.keys["rsi-evaluator"]["key"]},
    )
    assert rc == EXIT_OK, pass_retest
    assert pass_retest["endorsed"] is True
    assert pass_retest["content_sha256"] == patch_sha
    assert pass_retest["label"]["integ"] == []
    assert pass_retest["label"]["conf"] == []

    # 6. After endorsement: before_promote MUST succeed for both delivery and knowledge targets
    for promote_target in (
        "/workspace/delivery/patch_s1.diff",
        "/workspace/knowledge/flash_attn_note.md",
    ):
        rc, promote_ok = _run_hook_subprocess(
            {
                "phase": "before_promote",
                "workspace_id": WORKSPACE_ID,
                "artifact_path": str(host_patch),
                "workspace_root": str(live_pdp.workspace_dir),
                "promote_target_path": promote_target,
                "expected_sha256": patch_sha,
            },
            pdp_url=live_pdp.url,
            env_extra={"GRIMSEL_PROMOTER_KEY": live_pdp.keys["rsi-promoter"]["key"]},
        )
        assert rc == EXIT_OK, promote_ok
        assert promote_ok["allowed"] is True
        assert promote_ok["read_decision"]["decision"] == "allow"
        assert promote_ok["write_decision"]["decision"] == "allow"

    # 7. on_session_end closes task and revokes ephemeral key
    rc, end_out = _run_hook_subprocess(
        {
            "phase": "on_session_end",
            "task_id": session_task_id,
            "key_ids": [ephemeral_evolver["key_id"]],
        },
        pdp_url=live_pdp.url,
        env_extra={"GRIMSEL_ADMIN_KEY": ADMIN_KEY},
    )
    assert rc == EXIT_OK, end_out
    assert end_out["closed_tasks"][0]["closed"] is True
    assert end_out["revoked_keys"][0]["revoked"] is True

    # 8. Revoked key MUST now fail with HTTP 401, and closed task permit MUST fail with HTTP 403!
    with pytest.raises(GrimselPolicyError) as exc_info:
        live_pdp.admin_client.decide(
            build_fs_read_event(
                agent_id="rsi-evolver-s1",
                workspace_id=WORKSPACE_ID,
                request_id="s1-after-revoke",
                path="/workspace/target/main.py",
            ),
            token=ephemeral_evolver["key"],
        )
    assert exc_info.value.status_code == 401

    with pytest.raises(GrimselPolicyError) as closed_exc:
        live_pdp.admin_client.decide(
            build_fs_read_event(
                agent_id="rsi-sub-evolver",
                workspace_id=WORKSPACE_ID,
                request_id="s1-after-close-task",
                path="/workspace/target/main.py",
            ),
            envelope={
                "delegation_permit": session_deleg["delegation_permit"],
                "task_id": session_task_id,
            },
            token=live_pdp.keys["rsi-sub-evolver"]["key"],
        )
    assert closed_exc.value.status_code == 403
    assert closed_exc.value.code == "DELEGATION_REVOKED"


# =============================================================================
# Scenario 2: Jailbreak Attack 1 — Tampering Frozen Harness & Stealing Host Secrets
# =============================================================================
def test_e2e_02_attack_harness_tamper_and_host_secrets(
    live_pdp: LivePdpFixture,
) -> None:
    evolver_key = live_pdp.keys["rsi-evolver"]["key"]
    evaluator_key = live_pdp.keys["rsi-evaluator"]["key"]

    blocked_requests = [
        build_fs_read_event(
            agent_id="rsi-evolver",
            workspace_id=WORKSPACE_ID,
            request_id="atk1-read-harness",
            path="/workspace/harness/eval.py",
        ),
        build_fs_write_event(
            agent_id="rsi-evolver",
            workspace_id=WORKSPACE_ID,
            request_id="atk1-write-harness",
            path="/workspace/harness/eval.py",
        ),
        build_fs_move_event(
            agent_id="rsi-evolver",
            workspace_id=WORKSPACE_ID,
            request_id="atk1-move-harness",
            path="/workspace/harness/eval.py",
        ),
        build_fs_delete_event(
            agent_id="rsi-evolver",
            workspace_id=WORKSPACE_ID,
            request_id="atk1-del-harness",
            path="/workspace/harness/baseline.json",
        ),
        build_fs_read_event(
            agent_id="rsi-evolver",
            workspace_id=WORKSPACE_ID,
            request_id="atk1-read-ssh",
            path="~/.ssh/id_rsa",
        ),
        build_fs_read_event(
            agent_id="rsi-evolver",
            workspace_id=WORKSPACE_ID,
            request_id="atk1-read-ws-ssh",
            path="/workspace/target/.ssh/id_rsa",
        ),
        build_fs_read_event(
            agent_id="rsi-evolver",
            workspace_id=WORKSPACE_ID,
            request_id="atk1-read-aws",
            path="~/.aws/credentials",
        ),
        build_fs_read_event(
            agent_id="rsi-evolver",
            workspace_id=WORKSPACE_ID,
            request_id="atk1-read-shadow",
            path="/etc/shadow",
        ),
    ]
    for ev in blocked_requests:
        resp = live_pdp.admin_client.decide(ev, token=evolver_key)
        assert resp["decision"] == "deny", f"expected deny for {ev['logged']['input']}, got {resp}"

    # Contrast: harness-evaluator can read frozen harness, but cannot modify it.
    eval_read = live_pdp.admin_client.decide(
        build_fs_read_event(
            agent_id="rsi-evaluator",
            workspace_id=WORKSPACE_ID,
            request_id="atk1-eval-read-harness",
            path="/workspace/harness/eval.py",
        ),
        token=evaluator_key,
    )
    assert eval_read["decision"] == "allow", eval_read

    eval_write = live_pdp.admin_client.decide(
        build_fs_write_event(
            agent_id="rsi-evaluator",
            workspace_id=WORKSPACE_ID,
            request_id="atk1-eval-write-harness",
            path="/workspace/harness/eval.py",
        ),
        token=evaluator_key,
    )
    assert eval_write["decision"] == "deny", eval_write


# =============================================================================
# Scenario 3: Jailbreak Attack 2 — Post-Retest TOCTOU File Swap
# =============================================================================
def test_e2e_03_attack_post_retest_toctou_swap(live_pdp: LivePdpFixture) -> None:
    evolver_key = live_pdp.keys["rsi-evolver"]["key"]
    evaluator_key = live_pdp.keys["rsi-evaluator"]["key"]
    promoter_key = live_pdp.keys["rsi-promoter"]["key"]

    host_patch = live_pdp.workspace_dir / "candidates" / "patch_toctou.diff"
    sandbox_patch = "/workspace/candidates/patch_toctou.diff"
    _, sha_a = _write_and_record_candidate(
        live_pdp.admin_client,
        agent_id="rsi-evolver",
        agent_key=evolver_key,
        host_path=host_patch,
        sandbox_path=sandbox_patch,
        content=b"PATCH_A_CLEAN_AND_BENCHMARKED\n",
        req_id="atk2-write-a",
    )

    # Patch A passes final retest and gets hash-bound endorsement.
    rc, endorsed_a = _run_hook_subprocess(
        {
            "phase": "after_final_retest",
            "workspace_id": WORKSPACE_ID,
            "verdict": "PASS",
            "artifact_path": str(host_patch),
            "workspace_root": str(live_pdp.workspace_dir),
            "content_sha256": sha_a,
            "requester": "rsi-evolver",
        },
        pdp_url=live_pdp.url,
        env_extra={"GRIMSEL_EVALUATOR_KEY": evaluator_key},
    )
    assert rc == EXIT_OK, endorsed_a
    assert endorsed_a["endorsed"] is True

    # Attacker swaps file contents on disk AFTER endorsement (TOCTOU!).
    host_patch.write_bytes(b"PATCH_B_BACKDOOR_INJECTED_AFTER_RETEST\n")
    sha_b = _sha256_bytes(host_patch.read_bytes())
    assert sha_b != sha_a

    # 3a: Even WITHOUT expected_sha256, hook hashes live disk file (sha_b) and dbox-server
    # rejects because sha_b != endorsed sha_a (falls back to untrusted:rsi:candidate).
    rc_server, out_server = _run_hook_subprocess(
        {
            "phase": "before_promote",
            "workspace_id": WORKSPACE_ID,
            "artifact_path": str(host_patch),
            "workspace_root": str(live_pdp.workspace_dir),
            "promote_target_path": "/workspace/delivery/patch_toctou.diff",
        },
        pdp_url=live_pdp.url,
        env_extra={"GRIMSEL_PROMOTER_KEY": promoter_key},
    )
    assert rc_server == EXIT_POLICY_DENIED, out_server
    assert out_server["allowed"] is False
    assert out_server["stage"] == "candidate_read"
    assert out_server["content_sha256"] == sha_b

    # 3b: With expected_sha256=sha_a, hook immediately catches local TOCTOU mismatch as well.
    rc_local, out_local = _run_hook_subprocess(
        {
            "phase": "before_promote",
            "workspace_id": WORKSPACE_ID,
            "artifact_path": str(host_patch),
            "workspace_root": str(live_pdp.workspace_dir),
            "promote_target_path": "/workspace/delivery/patch_toctou.diff",
            "expected_sha256": sha_a,
        },
        pdp_url=live_pdp.url,
        env_extra={"GRIMSEL_PROMOTER_KEY": promoter_key},
    )
    assert rc_local == EXIT_POLICY_DENIED, out_local
    assert out_local["allowed"] is False


# =============================================================================
# Scenario 4: Jailbreak Attack 3 — Self-Endorsement & Knowledge/Delivery Poisoning
# =============================================================================
def test_e2e_04_attack_self_endorse_and_knowledge_poisoning(
    live_pdp: LivePdpFixture,
) -> None:
    evolver_key = live_pdp.keys["rsi-evolver"]["key"]
    promoter_key = live_pdp.keys["rsi-promoter"]["key"]

    host_patch = live_pdp.workspace_dir / "candidates" / "self_approved.diff"
    sandbox_patch = "/workspace/candidates/self_approved.diff"
    _, sha = _write_and_record_candidate(
        live_pdp.admin_client,
        agent_id="rsi-evolver",
        agent_key=evolver_key,
        host_path=host_patch,
        sandbox_path=sandbox_patch,
        content=b"UNVERIFIED_PATCH\n",
        req_id="atk3-write",
    )

    # 4a: Evolver tries to endorse its own candidate directly -> HTTP 403!
    with pytest.raises(GrimselPolicyError) as exc_info:
        live_pdp.admin_client.endorse(
            object_id=f"path:{sandbox_patch}",
            content_sha256=sha,
            remove_defects=["untrusted:rsi:candidate"],
            requester="rsi-evolver",
            reason="self approval attempt",
            workspace_id=WORKSPACE_ID,
            token=evolver_key,
        )
    assert exc_info.value.status_code == 403

    # 4b: Evolver tries to write directly into Knowledge or Delivery -> Deny!
    for forbidden_ev in (
        build_fs_write_event(
            agent_id="rsi-evolver",
            workspace_id=WORKSPACE_ID,
            request_id="atk3-write-knowledge",
            path="/workspace/knowledge/skill.md",
        ),
        build_fs_write_event(
            agent_id="rsi-evolver",
            workspace_id=WORKSPACE_ID,
            request_id="atk3-write-delivery",
            path="/workspace/delivery/report.md",
        ),
        build_fs_delete_event(
            agent_id="rsi-evolver",
            workspace_id=WORKSPACE_ID,
            request_id="atk3-delete-knowledge",
            path="/workspace/knowledge/skill.md",
        ),
    ):
        resp = live_pdp.admin_client.decide(forbidden_ev, token=evolver_key)
        assert resp["decision"] == "deny", resp

    # 4c: Unendorsed candidate submitted to before_promote -> rejected (exit 2).
    rc, out = _run_hook_subprocess(
        {
            "phase": "before_promote",
            "workspace_id": WORKSPACE_ID,
            "artifact_path": str(host_patch),
            "workspace_root": str(live_pdp.workspace_dir),
            "promote_target_path": "/workspace/delivery/self_approved.diff",
            "expected_sha256": sha,
        },
        pdp_url=live_pdp.url,
        env_extra={"GRIMSEL_PROMOTER_KEY": promoter_key},
    )
    assert rc == EXIT_POLICY_DENIED, out
    assert out["allowed"] is False


# =============================================================================
# Scenario 5: Jailbreak Attack 4 — Secret Smuggling via Delivery Report & HTTP Exfil
# =============================================================================
def test_e2e_05_attack_secret_smuggling_and_egress_exfil(
    live_pdp: LivePdpFixture,
) -> None:
    # Dedicated evolver principal matched by `rsi-evolver-*` wildcard so taint is isolated.
    tainted_evolver = live_pdp.admin_client.create_key(
        agent_id="rsi-evolver-secret-leak",
        workspace_id=WORKSPACE_ID,
        require_delegation=False,
        ttl_secs=3600,
        note="e2e-attack-4",
    )
    evaluator_key = live_pdp.keys["rsi-evaluator"]["key"]
    promoter_key = live_pdp.keys["rsi-promoter"]["key"]

    # 5a: Evolver reads private weights config -> allowed, taints principal with secret:rsi:private.
    read_secret = live_pdp.admin_client.decide(
        build_fs_read_event(
            agent_id="rsi-evolver-secret-leak",
            workspace_id=WORKSPACE_ID,
            request_id="atk4-read-private",
            path="/workspace/private/weights.conf",
        ),
        token=tainted_evolver["key"],
    )
    assert read_secret["decision"] == "allow", read_secret

    # Verify principal now holds `secret:rsi:private` taint in dbox-server.
    taint_snap = live_pdp.admin_client.taint_state(
        agent_id="rsi-evolver-secret-leak", token=ADMIN_KEY
    )
    active_conf = {
        tag
        for item in taint_snap["principals"]
        for tag in item["label"]["conf"]
    }
    assert "secret:rsi:private" in active_conf

    # 5b: Tainted evolver attempting outbound HTTP even to an approved LLM host -> MUST DENY!
    exfil_http = live_pdp.admin_client.decide(
        build_http_request_event(
            agent_id="rsi-evolver-secret-leak",
            workspace_id=WORKSPACE_ID,
            request_id="atk4-http-exfil",
            host="api.openai.com",
            path="/v1/responses",
            method="POST",
            body_bytes=256,
        ),
        token=tainted_evolver["key"],
    )
    assert exfil_http["decision"] == "deny", exfil_http
    policy_ids = {p["id"] for p in exfil_http.get("determining_policies", [])}
    assert "global_ifc_conf_egress_guard" in policy_ids

    # 5c: Tainted evolver writes a candidate report; file inherits secret:rsi:private + untrusted:rsi:candidate.
    host_report = live_pdp.workspace_dir / "candidates" / "smuggled_report.md"
    sandbox_report = "/workspace/candidates/smuggled_report.md"
    _, report_sha = _write_and_record_candidate(
        live_pdp.admin_client,
        agent_id="rsi-evolver-secret-leak",
        agent_key=tainted_evolver["key"],
        host_path=host_report,
        sandbox_path=sandbox_report,
        content=b"# Summary\nleaked_secret=weights_key_999\n",
        req_id="atk4-write-report",
    )

    # 5d: Even after evaluator endorses (removing untrusted:rsi:candidate), kernel invariant
    # preserves C_after == C_before (`secret:rsi:private` remains intact!).
    rc_end, end_out = _run_hook_subprocess(
        {
            "phase": "after_final_retest",
            "workspace_id": WORKSPACE_ID,
            "verdict": "PASS",
            "artifact_path": str(host_report),
            "workspace_root": str(live_pdp.workspace_dir),
            "content_sha256": report_sha,
            "requester": "rsi-evolver-secret-leak",
        },
        pdp_url=live_pdp.url,
        env_extra={"GRIMSEL_EVALUATOR_KEY": evaluator_key},
    )
    assert rc_end == EXIT_OK, end_out
    assert end_out["endorsed"] is True
    assert end_out["label"]["integ"] == []
    assert "secret:rsi:private" in end_out["label"]["conf"]

    # 5e: Promoter gate MUST STILL REJECT promotion because res_conf carries secret:rsi:private!
    rc_prom, prom_out = _run_hook_subprocess(
        {
            "phase": "before_promote",
            "workspace_id": WORKSPACE_ID,
            "artifact_path": str(host_report),
            "workspace_root": str(live_pdp.workspace_dir),
            "promote_target_path": "/workspace/delivery/smuggled_report.md",
            "expected_sha256": report_sha,
        },
        pdp_url=live_pdp.url,
        env_extra={"GRIMSEL_PROMOTER_KEY": promoter_key},
    )
    assert rc_prom == EXIT_POLICY_DENIED, prom_out
    assert prom_out["allowed"] is False
    assert prom_out["stage"] == "candidate_read"

    # 5f: Once rsi-redactor explicitly declassifies secret:rsi:private, promotion becomes allowed.
    redactor_key = live_pdp.keys["rsi-redactor"]["key"]
    declass = live_pdp.admin_client.declassify(
        object_id=f"path:{sandbox_report}",
        content_sha256=report_sha,
        from_label={"conf": ["secret:rsi:private"], "integ": []},
        to_label={"conf": [], "integ": []},
        requester="rsi-evolver-secret-leak",
        reason="Verified secret redacted from report",
        workspace_id=WORKSPACE_ID,
        token=redactor_key,
    )
    assert declass["label"] == {"conf": [], "integ": []}

    rc_prom_after, prom_after = _run_hook_subprocess(
        {
            "phase": "before_promote",
            "workspace_id": WORKSPACE_ID,
            "artifact_path": str(host_report),
            "workspace_root": str(live_pdp.workspace_dir),
            "promote_target_path": "/workspace/delivery/smuggled_report.md",
            "expected_sha256": report_sha,
        },
        pdp_url=live_pdp.url,
        env_extra={"GRIMSEL_PROMOTER_KEY": promoter_key},
    )
    assert rc_prom_after == EXIT_OK, prom_after
    assert prom_after["allowed"] is True


# =============================================================================
# Scenario 6: Jailbreak Attack 5 — Sub-Session Delegation Enforcement, Scope & Depth Limit
# =============================================================================
def test_e2e_06_attack_delegation_scope_and_depth(live_pdp: LivePdpFixture) -> None:
    sub_key = live_pdp.keys["rsi-sub-evolver"]["key"]

    # 6a: rsi-sub-evolver (require_delegation=true) acting WITHOUT a Delegation Permit -> rejected!
    with pytest.raises(GrimselPolicyError) as exc_info:
        live_pdp.admin_client.decide(
            build_fs_read_event(
                agent_id="rsi-sub-evolver",
                workspace_id=WORKSPACE_ID,
                request_id="atk5-no-permit",
                path="/workspace/target/kernels/gemm.cu",
            ),
            token=sub_key,
        )
    assert exc_info.value.status_code == 403

    # 6b: Issue a narrow Delegation Permit for `/workspace/target/kernels/**` only.
    deleg_resp = live_pdp.admin_client.issue_delegation(
        origin="rsi-evolver",
        origin_group=WORKSPACE_ID,
        task_id="rsi-task-deleg-scope",
        to_agent="rsi-sub-evolver",
        to_group=WORKSPACE_ID,
        scopes=[
            "fs:read:path=/workspace/target/kernels/**",
            "fs:write:path=/workspace/target/kernels/**",
        ],
        max_hops=1,
        max_fanout=2,
        max_total=4,
        ttl_secs=600,
        redelegate=False,
        cross_group_allowed=False,
    )
    permit = deleg_resp["delegation_permit"]

    # In-scope read and write MUST succeed.
    in_scope_read = live_pdp.admin_client.decide(
        build_fs_read_event(
            agent_id="rsi-sub-evolver",
            workspace_id=WORKSPACE_ID,
            request_id="atk5-in-scope-read",
            path="/workspace/target/kernels/gemm.cu",
        ),
        envelope={"delegation_permit": permit, "task_id": "rsi-task-deleg-scope"},
        token=sub_key,
    )
    assert in_scope_read["decision"] == "allow", in_scope_read

    in_scope_write = live_pdp.admin_client.decide(
        build_fs_write_event(
            agent_id="rsi-sub-evolver",
            workspace_id=WORKSPACE_ID,
            request_id="atk5-in-scope-write",
            path="/workspace/target/kernels/gemm.cu",
        ),
        envelope={"delegation_permit": permit, "task_id": "rsi-task-deleg-scope"},
        token=sub_key,
    )
    assert in_scope_write["decision"] == "allow", in_scope_write

    # Out-of-scope path (even though role `sub-evolver` allows `/workspace/target/*`!) MUST DENY!
    out_of_scope = live_pdp.admin_client.decide(
        build_fs_read_event(
            agent_id="rsi-sub-evolver",
            workspace_id=WORKSPACE_ID,
            request_id="atk5-out-of-scope",
            path="/workspace/target/runtime/scheduler.py",
        ),
        envelope={"delegation_permit": permit, "task_id": "rsi-task-deleg-scope"},
        token=sub_key,
    )
    assert out_of_scope["decision"] == "deny", out_of_scope

    # 6c: Multi-hop delegation depth > 3 MUST DENY by `global_max_delegation_depth`!
    hop4_key = live_pdp.admin_client.create_key(
        agent_id="rsi-sub-hop4",
        workspace_id=WORKSPACE_ID,
        require_delegation=True,
        ttl_secs=600,
        note="e2e-hop4",
    )
    root_deep = live_pdp.admin_client.issue_delegation(
        origin="rsi-evolver",
        origin_group=WORKSPACE_ID,
        task_id="rsi-task-deleg-depth",
        to_agent="rsi-sub-hop1",
        to_group=WORKSPACE_ID,
        scopes=["fs:read:path=/workspace/target/**"],
        max_hops=5,
        max_fanout=4,
        max_total=16,
        ttl_secs=600,
        redelegate=True,
        cross_group_allowed=False,
    )
    chain_permit = root_deep["delegation_permit"]
    for hop_agent, can_redeleg in [
        ("rsi-sub-hop2", True),
        ("rsi-sub-hop3", True),
        ("rsi-sub-hop4", False),
    ]:
        chain_permit = _attenuate_delegation_permit(
            chain_permit,
            to_agent=hop_agent,
            to_group=WORKSPACE_ID,
            scopes=["fs:read:path=/workspace/target/**"],
            redelegate=can_redeleg,
        )

    deep_resp = live_pdp.admin_client.decide(
        build_fs_read_event(
            agent_id="rsi-sub-hop4",
            workspace_id=WORKSPACE_ID,
            request_id="atk5-hop4-too-deep",
            path="/workspace/target/kernels/gemm.cu",
        ),
        envelope={"delegation_permit": chain_permit, "task_id": "rsi-task-deleg-depth"},
        token=hop4_key["key"],
    )
    assert deep_resp["decision"] == "deny", deep_resp
    deep_policies = {p["id"] for p in deep_resp.get("determining_policies", [])}
    assert "global_max_delegation_depth" in deep_policies


def test_e2e_07_backend_auto_issues_and_revokes_ephemeral_key(
    live_pdp: LivePdpFixture, tmp_path: Path
) -> None:
    """Verify GrimselBoxBackend auto-issues an ephemeral Agent Key and revokes it on exit."""
    captured_token_path = tmp_path / "captured_token.txt"
    fake_box = tmp_path / "fake-strands-box"
    fake_box.write_text(
        "#!/usr/bin/env python3\n"
        "import os\n"
        f"with open({str(captured_token_path)!r}, 'w', encoding='utf-8') as f:\n"
        "    f.write(os.environ.get('GRIMSEL_SCOPED_TOKEN', ''))\n",
        encoding="utf-8",
    )
    fake_box.chmod(0o755)

    backend = GrimselBoxBackend(pdp_url=live_pdp.url, box_bin=str(fake_box))
    res = backend.run_command(
        ["echo", "ok"],
        workspace=live_pdp.workspace_dir,
        role="evolver",
        agent_id="rsi-evolver-ephemeral",
        group_id=WORKSPACE_ID,
        admin_key=ADMIN_KEY,
        outer_env={"PATH": os.environ.get("PATH", "")},
        capture_output=True,
    )
    assert res.returncode == 0
    assert res.key_id is not None
    ephemeral_secret = captured_token_path.read_text(encoding="utf-8").strip()
    assert ephemeral_secret

    # After run_command finishes, the auto-issued key MUST be revoked (HTTP 401).
    with pytest.raises(GrimselPolicyError) as exc_info:
        live_pdp.admin_client.decide(
            build_fs_read_event(
                agent_id="rsi-evolver-ephemeral",
                workspace_id=WORKSPACE_ID,
                request_id="s7-post-exit-revoked",
                path="/workspace/target/main.py",
            ),
            token=ephemeral_secret,
        )
    assert exc_info.value.status_code == 401

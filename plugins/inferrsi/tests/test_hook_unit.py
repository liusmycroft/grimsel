"""Unit tests for grimsel_inferrsi.hook and grimsel_inferrsi.client."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys

import pytest

from grimsel_inferrsi.client import (
    EntityValue,
    GrimselClient,
    GrimselInputError,
    build_fs_read_event,
    build_fs_write_event,
    encode_dogwood_value,
    validate_pdp_url,
)
from grimsel_inferrsi.hook import (
    EXIT_INPUT_ERROR,
    EXIT_OK,
    EXIT_PDP_UNAVAILABLE,
    EXIT_POLICY_DENIED,
    ArtifactSecurityError,
    handle_hook,
    inspect_artifact_file,
    main as hook_main,
)


def _unused_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_validate_pdp_url_rejects_bad_schemes_and_queries() -> None:
    assert validate_pdp_url("http://127.0.0.1:8080/") == "http://127.0.0.1:8080"
    assert validate_pdp_url("https://pdp.internal:8443") == "https://pdp.internal:8443"

    for bad in [
        "",
        "   ",
        "file:///etc/passwd",
        "ftp://127.0.0.1:21",
        "http://127.0.0.1:8080?x=1",
        "http://127.0.0.1:8080#frag",
        "http://127.0.0.1:8080\r\nX-Injected: 1",
    ]:
        with pytest.raises(GrimselInputError):
            validate_pdp_url(bad)


def test_dogwood_event_wire_encoding() -> None:
    ev = build_fs_write_event(
        agent_id="rsi-evolver",
        workspace_id="ws-1",
        request_id="req-1",
        path="/workspace/candidates/patch.diff",
        kind="response",
        result="completed",
    )
    assert ev["action"] == {"namespace": ["Box", "Action"], "id": "fs:write"}
    assert ev["kind"] == "response"
    assert ev["principal"] == 'Box::Agent::"rsi-evolver"'
    assert ev["resource"] == 'Box::Resource::"ws-1"'
    assert ev["logged"]["requestId"] == ["s", "req-1"]
    assert ev["logged"]["input"] == [
        "o",
        {
            "path": ["s", "/workspace/candidates/patch.diff"],
            "operation": ["e", ["Box::FsWriteOperation", "write_content"]],
        },
    ]
    assert ev["context"]["output"] == [
        "o",
        {"result": ["e", ["Box::FsResponseResult", "completed"]]},
    ]
    assert encode_dogwood_value(EntityValue("Box::Agent", "a")) == [
        "e",
        ["Box::Agent", "a"],
    ]

    read_ev = build_fs_read_event(
        agent_id="rsi-promoter",
        workspace_id="ws-1",
        request_id="req-2",
        path="/workspace/candidates/patch.diff",
    )
    assert "output" not in read_ev["logged"]
    assert "output" not in read_ev["context"]


def test_inspect_artifact_file_computes_live_sha_and_blocks_symlinks(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "ws"
    cand_dir = ws / "candidates"
    cand_dir.mkdir(parents=True)
    target = cand_dir / "patch.diff"
    body = b"--- a/kernel.cu\n+++ b/kernel.cu\n"
    target.write_bytes(body)

    snap = inspect_artifact_file(target, workspace_root=ws)
    assert snap.content_sha256 == hashlib.sha256(body).hexdigest()
    assert snap.sandbox_path == "/workspace/candidates/patch.diff"
    assert snap.size_bytes == len(body)
    assert snap.file_meta["inode"] == target.stat().st_ino
    assert snap.file_meta["dev"] == target.stat().st_dev
    assert snap.file_meta["gen"] == 0

    # Direct symlink artifact must be rejected.
    outside = tmp_path / "secret.txt"
    outside.write_text("TOP_SECRET", encoding="utf-8")
    link = cand_dir / "evil.diff"
    link.symlink_to(outside)
    with pytest.raises(ArtifactSecurityError):
        inspect_artifact_file(link, workspace_root=ws)
    with pytest.raises(ArtifactSecurityError):
        inspect_artifact_file(link)

    # Intermediate symlink directory escape must be rejected.
    escape_dir = tmp_path / "outside_dir"
    escape_dir.mkdir()
    (escape_dir / "leak.txt").write_text("LEAK", encoding="utf-8")
    dir_link = cand_dir / "jump"
    dir_link.symlink_to(escape_dir)
    with pytest.raises(ArtifactSecurityError):
        inspect_artifact_file(dir_link / "leak.txt", workspace_root=ws)

    # Traversal segments '..' must be rejected.
    with pytest.raises(GrimselInputError):
        inspect_artifact_file(str(cand_dir / ".." / ".." / "secret.txt"), workspace_root=ws)

    # Directory (non-regular file) must be rejected.
    with pytest.raises(ArtifactSecurityError):
        inspect_artifact_file(cand_dir, workspace_root=ws)


def test_hook_after_final_retest_non_pass_withholds_endorsement() -> None:
    port = _unused_loopback_port()
    code, out = handle_hook(
        {
            "phase": "after_final_retest",
            "verdict": "FAIL",
            "artifact_path": "/nonexistent/does-not-matter",
        },
        pdp_url_override=f"http://127.0.0.1:{port}",
    )
    assert code == EXIT_OK
    assert out["ok"] is True
    assert out["endorsed"] is False
    assert out["verdict"] == "FAIL"


def test_hook_toctou_mismatch_rejected_before_network_call(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    cand = ws / "candidates" / "patch.diff"
    cand.parent.mkdir(parents=True)
    cand.write_bytes(b"tampered-content")
    stale_sha = hashlib.sha256(b"original-content").hexdigest()
    port = _unused_loopback_port()

    code_retest, out_retest = handle_hook(
        {
            "phase": "after_final_retest",
            "verdict": "PASS",
            "artifact_path": str(cand),
            "workspace_root": str(ws),
            "content_sha256": stale_sha,
        },
        pdp_url_override=f"http://127.0.0.1:{port}",
        env={"GRIMSEL_EVALUATOR_KEY": "eval-key"},
    )
    assert code_retest == EXIT_POLICY_DENIED
    assert out_retest["ok"] is False
    assert "TOCTOU" in out_retest["error"]

    code_promote, out_promote = handle_hook(
        {
            "phase": "before_promote",
            "artifact_path": str(cand),
            "workspace_root": str(ws),
            "promote_target_path": "/workspace/delivery/patch.diff",
            "expected_sha256": stale_sha,
        },
        pdp_url_override=f"http://127.0.0.1:{port}",
        env={"GRIMSEL_PROMOTER_KEY": "prom-key"},
    )
    assert code_promote == EXIT_POLICY_DENIED
    assert out_promote["ok"] is False
    assert out_promote["allowed"] is False


def test_hook_fail_closed_exit_codes_for_unreachable_pdp_and_bad_input(
    tmp_path: Path,
) -> None:
    port = _unused_loopback_port()
    dead_url = f"http://127.0.0.1:{port}"

    # Unreachable PDP -> exit code 4 (fail-closed).
    code_start, out_start = handle_hook(
        {"phase": "after_start"},
        pdp_url_override=dead_url,
        timeout=1.0,
    )
    assert code_start == EXIT_PDP_UNAVAILABLE
    assert out_start["ok"] is False

    # Missing required key env -> exit code 3.
    ws = tmp_path / "ws"
    cand = ws / "candidates" / "ok.diff"
    cand.parent.mkdir(parents=True)
    cand.write_bytes(b"ok")
    code_missing_key, out_missing = handle_hook(
        {
            "phase": "before_promote",
            "artifact_path": str(cand),
            "workspace_root": str(ws),
            "promote_target_path": "/workspace/delivery/ok.diff",
        },
        pdp_url_override=dead_url,
        env={},
    )
    assert code_missing_key == EXIT_INPUT_ERROR
    assert out_missing["ok"] is False

    # promote_target_path traversal -> exit code 2.
    code_trav, out_trav = handle_hook(
        {
            "phase": "before_promote",
            "artifact_path": str(cand),
            "workspace_root": str(ws),
            "promote_target_path": "/workspace/delivery/../../etc/cron.d/pwn",
        },
        pdp_url_override=dead_url,
        env={"GRIMSEL_PROMOTER_KEY": "prom-key"},
    )
    assert code_trav == EXIT_POLICY_DENIED
    assert out_trav["ok"] is False

    # Unknown phase -> exit code 3.
    code_unknown, _ = handle_hook({"phase": "nonexistent"}, pdp_url_override=dead_url)
    assert code_unknown == EXIT_INPUT_ERROR

    # CLI invalid JSON from --input file -> exit code 3.
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "grimsel_inferrsi.hook", "--input", str(bad_json)],
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")},
        check=False,
    )
    assert proc.returncode == EXIT_INPUT_ERROR
    parsed = json.loads(proc.stdout)
    assert parsed["ok"] is False
    assert parsed["exit_code"] == EXIT_INPUT_ERROR


def test_client_rejects_bad_path_segments() -> None:
    client = GrimselClient("http://127.0.0.1:8080")
    with pytest.raises(GrimselInputError):
        client.revoke_key("../admin")
    with pytest.raises(GrimselInputError):
        client.close_task("task/evil")

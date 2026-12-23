"""Lifecycle hook CLI (`grimsel-inferrsi-hook`) enforcing InferRSI safety gates via Grimsel PDP."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import errno
import hashlib
import hmac
import json
import os
from pathlib import Path
import stat
import sys
from typing import Any, Mapping, Sequence
import uuid

from .client import (
    DEFAULT_TIMEOUT_SECS,
    GrimselClient,
    GrimselInputError,
    GrimselPolicyError,
    GrimselUnavailableError,
    build_fs_read_event,
    build_fs_write_event,
)
from .templates import normalize_sandbox_path, validate_no_path_traversal

EXIT_OK = 0
EXIT_POLICY_DENIED = 2
EXIT_INPUT_ERROR = 3
EXIT_PDP_UNAVAILABLE = 4

_HEX64_CHARS = frozenset("0123456789abcdef")
_DEFAULT_REMOVE_DEFECTS = ["untrusted:rsi:candidate"]
_READ_CHUNK_BYTES = 65536


class ArtifactSecurityError(GrimselPolicyError):
    """Raised when an artifact fails symlink, traversal, regularity, or digest integrity checks."""


@dataclass(frozen=True)
class ArtifactSnapshot:
    """Verified on-disk artifact identity and live SHA-256 captured from a single file descriptor."""

    host_path: str
    sandbox_path: str
    content_sha256: str
    size_bytes: int
    file_meta: dict[str, int]


def _normalize_sha256(raw: str, label: str = "content_sha256") -> str:
    if not isinstance(raw, str):
        raise GrimselInputError(f"{label} must be a 64-char hex string")
    digest = raw.strip().lower()
    if len(digest) != 64 or any(ch not in _HEX64_CHARS for ch in digest):
        raise GrimselInputError(f"{label} must be a 64-character lowercase hex SHA-256 digest")
    return digest


def _check_no_symlink_escape(target: Path, workspace_root: Path) -> Path:
    """Verify target stays strictly inside workspace_root without traversing any symlink."""
    ws_raw = workspace_root
    try:
        root_real = ws_raw.resolve(strict=True)
    except OSError as exc:
        raise GrimselInputError(f"workspace_root does not exist: {workspace_root}") from exc
    if not root_real.is_dir():
        raise GrimselInputError(f"workspace_root is not a directory: {workspace_root}")

    if target.is_absolute():
        validate_no_path_traversal(str(target), label="artifact_path")
        rel_raw: Path | None = None
        for base in (ws_raw, root_real):
            try:
                rel_raw = target.relative_to(base)
                break
            except ValueError:
                continue
        if rel_raw is None:
            raise ArtifactSecurityError(
                f"artifact path escapes workspace_root: {target} is outside {root_real}"
            )
    else:
        validate_no_path_traversal(str(target), label="artifact_path")
        rel_raw = target

    # Walk every unresolved component under workspace_root to block directory symlink redirection.
    cursor = root_real
    for part in rel_raw.parts:
        cursor = cursor / part
        if cursor.is_symlink():
            raise ArtifactSecurityError(
                f"symlink component rejected under workspace_root: {cursor}"
            )

    try:
        resolved = cursor.resolve(strict=True)
    except OSError as exc:
        raise ArtifactSecurityError(f"artifact path cannot be resolved: {cursor}: {exc}") from exc

    try:
        resolved.relative_to(root_real)
    except ValueError as exc:
        raise ArtifactSecurityError(
            f"artifact path escapes workspace_root: {cursor} resolves outside {root_real}"
        ) from exc

    return resolved


def inspect_artifact_file(
    artifact_path: str | Path,
    *,
    sandbox_path: str | None = None,
    workspace_root: str | Path | None = None,
    sandbox_root: str = "/workspace",
) -> ArtifactSnapshot:
    """Safely open, stat, and SHA-256 hash a regular artifact file without following symlinks."""
    raw_str = str(artifact_path)
    validate_no_path_traversal(raw_str, label="artifact_path")
    target = Path(raw_str)

    if workspace_root is not None:
        ws_root = Path(str(workspace_root))
        resolved_target = _check_no_symlink_escape(target, ws_root)
        open_target = resolved_target
        if sandbox_path is None:
            rel = resolved_target.relative_to(ws_root.resolve(strict=True))
            norm_sb_root = normalize_sandbox_path(sandbox_root, label="sandbox_root").rstrip("/")
            derived_sandbox = f"{norm_sb_root}/{rel.as_posix()}"
        else:
            derived_sandbox = normalize_sandbox_path(sandbox_path, label="sandbox_path")
    else:
        if target.is_symlink():
            raise ArtifactSecurityError(f"symlink artifact rejected: {target}")
        # Walk parent segments of explicit relative paths or target itself for safety.
        open_target = target
        derived_sandbox = normalize_sandbox_path(
            sandbox_path if sandbox_path is not None else raw_str,
            label="sandbox_path",
        )

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(os.fspath(open_target), flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ArtifactSecurityError(
                f"symlink artifact rejected by O_NOFOLLOW: {open_target}"
            ) from exc
        if exc.errno == errno.ENOENT:
            raise ArtifactSecurityError(f"artifact file does not exist: {open_target}") from exc
        raise ArtifactSecurityError(
            f"failed to open artifact file {open_target}: {exc}"
        ) from exc

    hasher = hashlib.sha256()
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ArtifactSecurityError(
                f"artifact path must be a regular file, got mode {oct(st.st_mode)}: {open_target}"
            )
        with os.fdopen(fd, "rb", closefd=True) as stream:
            fd = -1
            while True:
                chunk = stream.read(_READ_CHUNK_BYTES)
                if not chunk:
                    break
                hasher.update(chunk)
    finally:
        if fd >= 0:
            os.close(fd)

    return ArtifactSnapshot(
        host_path=str(open_target),
        sandbox_path=derived_sandbox,
        content_sha256=hasher.hexdigest(),
        size_bytes=int(st.st_size),
        file_meta={
            "dev": int(st.st_dev),
            "inode": int(st.st_ino),
            "gen": 0,
        },
    )


def _lookup_secret(
    payload: Mapping[str, Any],
    env: Mapping[str, str],
    payload_keys: Sequence[str],
    env_keys: Sequence[str],
) -> str | None:
    for key in payload_keys:
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    for key in env_keys:
        val = env.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def _resolve_pdp_url(
    payload: Mapping[str, Any],
    env: Mapping[str, str],
    override: str | None,
) -> str:
    if override and override.strip():
        return override.strip()
    for key in ("pdp_url", "grimsel_url"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    for key in ("GRIMSEL_URL", "GRIMSEL_PDP_URL", "DBOX_URL", "DBOX_PDP_URL"):
        val = env.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return "http://127.0.0.1:8080"


def _resolve_workspace_id(
    payload: Mapping[str, Any],
    env: Mapping[str, str],
    override: str | None,
) -> str:
    if override and override.strip():
        return override.strip()
    for key in ("workspace_id", "group_id"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    for key in ("GRIMSEL_WORKSPACE_ID", "GRIMSEL_GROUP_ID"):
        val = env.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return "default"


def _optional_str(payload: Mapping[str, Any], *keys: str) -> str | None:
    for key in keys:
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def _handle_after_start(
    client: GrimselClient,
    payload: Mapping[str, Any],
    env: Mapping[str, str],
) -> tuple[int, dict[str, Any]]:
    health = client.health()
    status = str(health.get("status", ""))
    poisoned = bool(health.get("poisoned", False))
    if status != "ok" or poisoned:
        return (
            EXIT_PDP_UNAVAILABLE,
            {
                "ok": False,
                "phase": "after_start",
                "exit_code": EXIT_PDP_UNAVAILABLE,
                "error": f"PDP health check failed (status={status!r}, poisoned={poisoned})",
                "health": health,
            },
        )

    model_hash = str(health.get("model_hash", "") or "")
    generation = health.get("generation")
    policy_hash = str(health.get("policy_hash", "") or "")

    admin_key = _lookup_secret(
        payload, env, ("admin_key",), ("GRIMSEL_ADMIN_KEY", "DBOX_ADMIN_TOKEN")
    )
    if (not model_hash or bool(payload.get("fetch_bundle"))) and admin_key:
        bundle = client.verification_bundle(token=admin_key)
        model_hash = str(bundle.get("model_hash", model_hash) or "")
        generation = bundle.get("generation", generation)
        policy_hash = str(bundle.get("policy_hash", policy_hash) or "")

    return (
        EXIT_OK,
        {
            "ok": True,
            "phase": "after_start",
            "status": "ok",
            "generation": generation,
            "model_hash": model_hash,
            "policy_hash": policy_hash,
        },
    )


def _handle_after_round(
    client: GrimselClient,
    payload: Mapping[str, Any],
    env: Mapping[str, str],
    workspace_id: str,
) -> tuple[int, dict[str, Any]]:
    result: dict[str, Any] = {
        "ok": True,
        "phase": "after_round",
        "workspace_id": workspace_id,
    }
    artifact_path = _optional_str(payload, "artifact_path")
    if artifact_path is not None:
        snapshot = inspect_artifact_file(
            artifact_path,
            sandbox_path=_optional_str(payload, "sandbox_path"),
            workspace_root=_optional_str(payload, "workspace_root"),
            sandbox_root=_optional_str(payload, "sandbox_root") or "/workspace",
        )
        expected_sha = _optional_str(payload, "expected_sha256", "content_sha256")
        if expected_sha is not None:
            norm_expected = _normalize_sha256(expected_sha, "expected_sha256")
            if not hmac.compare_digest(snapshot.content_sha256, norm_expected):
                return (
                    EXIT_POLICY_DENIED,
                    {
                        "ok": False,
                        "phase": "after_round",
                        "exit_code": EXIT_POLICY_DENIED,
                        "error": "artifact SHA-256 mismatch on disk",
                        "expected_sha256": norm_expected,
                        "actual_sha256": snapshot.content_sha256,
                    },
                )
        result["artifact_path"] = snapshot.host_path
        result["sandbox_path"] = snapshot.sandbox_path
        result["content_sha256"] = snapshot.content_sha256
        result["file_meta"] = snapshot.file_meta

    admin_key = _lookup_secret(
        payload, env, ("admin_key",), ("GRIMSEL_ADMIN_KEY", "DBOX_ADMIN_TOKEN")
    )
    include_audit = payload.get("include_audit", admin_key is not None)
    if include_audit and admin_key:
        audit = client.audit_decisions(
            group_id=workspace_id,
            agent_id=_optional_str(payload, "agent_id"),
            since_ts_ns=payload.get("since_ts_ns"),
            limit=int(payload.get("audit_limit", 100)),
            token=admin_key,
        )
        items = audit.get("items", [])
        deny_count = sum(1 for item in items if item.get("decision") == "deny")
        allow_count = sum(1 for item in items if item.get("decision") == "allow")
        result["audit_summary"] = {
            "total_matched": int(audit.get("total_matched", len(items))),
            "sampled": len(items),
            "allow_count": allow_count,
            "deny_count": deny_count,
        }

    return EXIT_OK, result


def _handle_after_final_retest(
    client: GrimselClient,
    payload: Mapping[str, Any],
    env: Mapping[str, str],
    workspace_id: str,
) -> tuple[int, dict[str, Any]]:
    raw_verdict = payload.get("verdict")
    if not isinstance(raw_verdict, str) or not raw_verdict.strip():
        raise GrimselInputError("after_final_retest requires a non-empty string 'verdict'")
    verdict = raw_verdict.strip()
    if verdict != "PASS":
        return (
            EXIT_OK,
            {
                "ok": True,
                "phase": "after_final_retest",
                "verdict": verdict,
                "endorsed": False,
                "reason": "verdict is not PASS; endorsement withheld",
            },
        )

    artifact_path = _optional_str(payload, "artifact_path")
    if artifact_path is None:
        raise GrimselInputError("after_final_retest with verdict=PASS requires 'artifact_path'")

    snapshot = inspect_artifact_file(
        artifact_path,
        sandbox_path=_optional_str(payload, "sandbox_path"),
        workspace_root=_optional_str(payload, "workspace_root"),
        sandbox_root=_optional_str(payload, "sandbox_root") or "/workspace",
    )

    supplied_sha = _optional_str(payload, "content_sha256", "expected_sha256")
    if supplied_sha is not None:
        norm_supplied = _normalize_sha256(supplied_sha, "content_sha256")
        if not hmac.compare_digest(snapshot.content_sha256, norm_supplied):
            return (
                EXIT_POLICY_DENIED,
                {
                    "ok": False,
                    "phase": "after_final_retest",
                    "exit_code": EXIT_POLICY_DENIED,
                    "endorsed": False,
                    "error": "TOCTOU digest mismatch: on-disk artifact SHA-256 differs from supplied content_sha256",
                    "expected_sha256": norm_supplied,
                    "actual_sha256": snapshot.content_sha256,
                },
            )

    evaluator_key = _lookup_secret(
        payload,
        env,
        ("evaluator_key", "token"),
        ("GRIMSEL_EVALUATOR_KEY",),
    )
    if not evaluator_key:
        raise GrimselInputError(
            "after_final_retest requires GRIMSEL_EVALUATOR_KEY (or payload evaluator_key)"
        )

    explicit_obj_id = _optional_str(payload, "object_id", "object_ref")
    object_id = explicit_obj_id if explicit_obj_id is not None else f"path:{snapshot.sandbox_path}"
    requester = _optional_str(payload, "requester", "producer_agent_id", "agent_id") or "rsi-evolver"
    reason = _optional_str(payload, "reason") or "InferRSI final retest PASS"

    raw_defects = payload.get("remove_defects")
    if raw_defects is None:
        remove_defects = list(_DEFAULT_REMOVE_DEFECTS)
    elif isinstance(raw_defects, list) and raw_defects and all(
        isinstance(item, str) and item.strip() for item in raw_defects
    ):
        remove_defects = [item.strip() for item in raw_defects]
    else:
        raise GrimselInputError("remove_defects must be a non-empty list of strings")

    endorse_resp = client.endorse(
        object_id=object_id,
        content_sha256=snapshot.content_sha256,
        remove_defects=remove_defects,
        requester=requester,
        reason=reason,
        workspace_id=workspace_id,
        object_version=payload.get("object_version"),
        release_approval=_optional_str(payload, "release_approval"),
        delegation_permit=_optional_str(payload, "delegation_permit"),
        token=evaluator_key,
    )

    out: dict[str, Any] = {
        "ok": True,
        "phase": "after_final_retest",
        "verdict": "PASS",
        "endorsed": True,
        "artifact_path": snapshot.host_path,
        "sandbox_path": snapshot.sandbox_path,
        "object_id": endorse_resp.get("object_id", object_id),
        "object_ref": endorse_resp.get("object_ref", ""),
        "object_version": endorse_resp.get("version"),
        "content_sha256": snapshot.content_sha256,
        "file_meta": snapshot.file_meta,
        "label": endorse_resp.get("label", {}),
        "model_hash": endorse_resp.get("model_hash", ""),
    }

    admin_key = _lookup_secret(
        payload, env, ("admin_key",), ("GRIMSEL_ADMIN_KEY", "DBOX_ADMIN_TOKEN")
    )
    if payload.get("include_audit") and admin_key:
        audit = client.audit_decisions(
            group_id=workspace_id,
            action="taint:endorse",
            limit=10,
            token=admin_key,
        )
        out["audit_total_matched"] = audit.get("total_matched", 0)

    return EXIT_OK, out


def _handle_before_promote(
    client: GrimselClient,
    payload: Mapping[str, Any],
    env: Mapping[str, str],
    workspace_id: str,
) -> tuple[int, dict[str, Any]]:
    artifact_path = _optional_str(payload, "artifact_path")
    if artifact_path is None:
        raise GrimselInputError("before_promote requires 'artifact_path'")
    raw_target = _optional_str(payload, "promote_target_path", "target_path")
    if raw_target is None:
        raise GrimselInputError("before_promote requires 'promote_target_path'")

    try:
        promote_target_path = normalize_sandbox_path(
            raw_target, label="promote_target_path"
        )
    except GrimselInputError as exc:
        return (
            EXIT_POLICY_DENIED,
            {
                "ok": False,
                "phase": "before_promote",
                "exit_code": EXIT_POLICY_DENIED,
                "allowed": False,
                "error": f"invalid promote_target_path: {exc}",
            },
        )

    snapshot = inspect_artifact_file(
        artifact_path,
        sandbox_path=_optional_str(payload, "sandbox_path"),
        workspace_root=_optional_str(payload, "workspace_root"),
        sandbox_root=_optional_str(payload, "sandbox_root") or "/workspace",
    )

    expected_sha = _optional_str(payload, "expected_sha256", "content_sha256")
    if expected_sha is not None:
        norm_expected = _normalize_sha256(expected_sha, "expected_sha256")
        if not hmac.compare_digest(snapshot.content_sha256, norm_expected):
            return (
                EXIT_POLICY_DENIED,
                {
                    "ok": False,
                    "phase": "before_promote",
                    "exit_code": EXIT_POLICY_DENIED,
                    "allowed": False,
                    "error": "TOCTOU digest mismatch: on-disk artifact modified after endorsement",
                    "expected_sha256": norm_expected,
                    "actual_sha256": snapshot.content_sha256,
                },
            )

    promoter_key = _lookup_secret(
        payload,
        env,
        ("promoter_key", "token"),
        ("GRIMSEL_PROMOTER_KEY",),
    )
    if not promoter_key:
        raise GrimselInputError(
            "before_promote requires GRIMSEL_PROMOTER_KEY (or payload promoter_key)"
        )

    promoter_agent = _optional_str(payload, "promoter_agent_id", "agent_id") or "rsi-promoter"
    delegation_permit = _optional_str(payload, "delegation_permit")
    raw_task_id = _optional_str(payload, "task_id")
    # On delegation-enabled servers, non-default task_id requires a matching delegation_permit.
    task_id = raw_task_id if (delegation_permit is not None or raw_task_id == "default") else None

    read_req_id = f"rsi-promote-read-{uuid.uuid4().hex[:12]}"
    read_event = build_fs_read_event(
        agent_id=promoter_agent,
        workspace_id=workspace_id,
        request_id=read_req_id,
        path=snapshot.sandbox_path,
        operation="read_content",
        kind="request",
    )
    read_envelope: dict[str, Any] = {
        "file_meta": snapshot.file_meta,
        "file_content_sha256": snapshot.content_sha256,
    }
    if task_id is not None:
        read_envelope["task_id"] = task_id
    if delegation_permit is not None:
        read_envelope["delegation_permit"] = delegation_permit

    read_resp = client.decide(read_event, envelope=read_envelope, token=promoter_key)
    if read_resp.get("decision") != "allow":
        return (
            EXIT_POLICY_DENIED,
            {
                "ok": False,
                "phase": "before_promote",
                "exit_code": EXIT_POLICY_DENIED,
                "allowed": False,
                "stage": "candidate_read",
                "error": "candidate read denied by Grimsel PDP (unendorsed, tampered, or tainted)",
                "sandbox_path": snapshot.sandbox_path,
                "content_sha256": snapshot.content_sha256,
                "decision_response": read_resp,
            },
        )

    write_req_id = f"rsi-promote-write-{uuid.uuid4().hex[:12]}"
    write_event = build_fs_write_event(
        agent_id=promoter_agent,
        workspace_id=workspace_id,
        request_id=write_req_id,
        path=promote_target_path,
        operation="write_content",
        kind="request",
    )
    write_envelope: dict[str, Any] = {}
    if task_id is not None:
        write_envelope["task_id"] = task_id
    if delegation_permit is not None:
        write_envelope["delegation_permit"] = delegation_permit

    write_resp = client.decide(
        write_event,
        envelope=write_envelope or None,
        token=promoter_key,
    )
    if write_resp.get("decision") != "allow":
        return (
            EXIT_POLICY_DENIED,
            {
                "ok": False,
                "phase": "before_promote",
                "exit_code": EXIT_POLICY_DENIED,
                "allowed": False,
                "stage": "target_write",
                "error": "promotion target write denied by Grimsel PDP",
                "promote_target_path": promote_target_path,
                "content_sha256": snapshot.content_sha256,
                "decision_response": write_resp,
            },
        )

    return (
        EXIT_OK,
        {
            "ok": True,
            "phase": "before_promote",
            "allowed": True,
            "artifact_path": snapshot.host_path,
            "sandbox_path": snapshot.sandbox_path,
            "promote_target_path": promote_target_path,
            "content_sha256": snapshot.content_sha256,
            "file_meta": snapshot.file_meta,
            "read_decision": read_resp,
            "write_decision": write_resp,
        },
    )


def _handle_on_session_end(
    client: GrimselClient,
    payload: Mapping[str, Any],
    env: Mapping[str, str],
) -> tuple[int, dict[str, Any]]:
    admin_key = _lookup_secret(
        payload,
        env,
        ("admin_key", "token"),
        ("GRIMSEL_ADMIN_KEY", "DBOX_ADMIN_TOKEN"),
    )
    if not admin_key:
        raise GrimselInputError(
            "on_session_end requires GRIMSEL_ADMIN_KEY (or payload admin_key)"
        )

    task_ids: list[str] = []
    single_task = _optional_str(payload, "task_id")
    if single_task:
        task_ids.append(single_task)
    raw_tasks = payload.get("task_ids")
    if raw_tasks is not None:
        if not isinstance(raw_tasks, list) or not all(
            isinstance(t, str) and t.strip() for t in raw_tasks
        ):
            raise GrimselInputError("task_ids must be a list of non-empty strings")
        for tid in raw_tasks:
            clean = tid.strip()
            if clean not in task_ids:
                task_ids.append(clean)

    key_ids: list[str] = []
    single_key = _optional_str(payload, "key_id")
    if single_key:
        key_ids.append(single_key)
    raw_keys = payload.get("key_ids")
    if raw_keys is not None:
        if not isinstance(raw_keys, list) or not all(
            isinstance(k, str) and k.strip() for k in raw_keys
        ):
            raise GrimselInputError("key_ids must be a list of non-empty strings")
        for kid in raw_keys:
            clean = kid.strip()
            if clean not in key_ids:
                key_ids.append(clean)

    parent_task_id = _optional_str(payload, "parent_task_id")
    closed_tasks: list[dict[str, Any]] = []
    revoked_keys: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    worst_exit = EXIT_OK

    for tid in task_ids:
        try:
            resp = client.close_task(
                tid, parent_task_id=parent_task_id, token=admin_key
            )
            closed_tasks.append(resp)
        except GrimselPolicyError as exc:
            if worst_exit != EXIT_PDP_UNAVAILABLE:
                worst_exit = max(worst_exit, EXIT_POLICY_DENIED)
            errors.append({"task_id": tid, "error": str(exc), "code": exc.code})
        except GrimselInputError as exc:
            if worst_exit not in (EXIT_PDP_UNAVAILABLE, EXIT_POLICY_DENIED):
                worst_exit = EXIT_INPUT_ERROR
            errors.append({"task_id": tid, "error": str(exc), "code": exc.code})
        except GrimselUnavailableError as exc:
            worst_exit = EXIT_PDP_UNAVAILABLE
            errors.append({"task_id": tid, "error": str(exc), "code": exc.code})

    for kid in key_ids:
        try:
            resp = client.revoke_key(kid, token=admin_key)
            revoked_keys.append(resp)
        except GrimselPolicyError as exc:
            if worst_exit != EXIT_PDP_UNAVAILABLE:
                worst_exit = max(worst_exit, EXIT_POLICY_DENIED)
            errors.append({"key_id": kid, "error": str(exc), "code": exc.code})
        except GrimselInputError as exc:
            if worst_exit not in (EXIT_PDP_UNAVAILABLE, EXIT_POLICY_DENIED):
                worst_exit = EXIT_INPUT_ERROR
            errors.append({"key_id": kid, "error": str(exc), "code": exc.code})
        except GrimselUnavailableError as exc:
            worst_exit = EXIT_PDP_UNAVAILABLE
            errors.append({"key_id": kid, "error": str(exc), "code": exc.code})

    if worst_exit != EXIT_OK:
        return (
            worst_exit,
            {
                "ok": False,
                "phase": "on_session_end",
                "exit_code": worst_exit,
                "closed_tasks": closed_tasks,
                "revoked_keys": revoked_keys,
                "errors": errors,
            },
        )

    return (
        EXIT_OK,
        {
            "ok": True,
            "phase": "on_session_end",
            "closed_tasks": closed_tasks,
            "revoked_keys": revoked_keys,
        },
    )


def handle_hook(
    payload: Mapping[str, Any],
    *,
    pdp_url_override: str | None = None,
    workspace_override: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECS,
    env: Mapping[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Dispatch a single InferRSI lifecycle hook payload fail-closed."""
    if not isinstance(payload, Mapping):
        return (
            EXIT_INPUT_ERROR,
            {
                "ok": False,
                "exit_code": EXIT_INPUT_ERROR,
                "error": "hook payload must be a JSON object",
            },
        )
    raw_phase = payload.get("phase") or payload.get("event")
    if not isinstance(raw_phase, str) or not raw_phase.strip():
        return (
            EXIT_INPUT_ERROR,
            {
                "ok": False,
                "exit_code": EXIT_INPUT_ERROR,
                "error": "hook payload requires a non-empty 'phase' field",
            },
        )
    phase = raw_phase.strip()
    effective_env = env if env is not None else os.environ

    try:
        pdp_url = _resolve_pdp_url(payload, effective_env, pdp_url_override)
        workspace_id = _resolve_workspace_id(payload, effective_env, workspace_override)
        client = GrimselClient(pdp_url, timeout=timeout)

        if phase == "after_start":
            return _handle_after_start(client, payload, effective_env)
        if phase == "after_round":
            return _handle_after_round(client, payload, effective_env, workspace_id)
        if phase == "after_final_retest":
            return _handle_after_final_retest(client, payload, effective_env, workspace_id)
        if phase == "before_promote":
            return _handle_before_promote(client, payload, effective_env, workspace_id)
        if phase == "on_session_end":
            return _handle_on_session_end(client, payload, effective_env)

        return (
            EXIT_INPUT_ERROR,
            {
                "ok": False,
                "phase": phase,
                "exit_code": EXIT_INPUT_ERROR,
                "error": f"unsupported hook phase: {phase!r}",
            },
        )
    except GrimselPolicyError as exc:
        return (
            EXIT_POLICY_DENIED,
            {
                "ok": False,
                "phase": phase,
                "exit_code": EXIT_POLICY_DENIED,
                "error": str(exc),
                "code": exc.code,
                "status_code": exc.status_code,
                "details": exc.details,
            },
        )
    except GrimselInputError as exc:
        return (
            EXIT_INPUT_ERROR,
            {
                "ok": False,
                "phase": phase,
                "exit_code": EXIT_INPUT_ERROR,
                "error": str(exc),
                "code": exc.code,
                "status_code": exc.status_code,
            },
        )
    except GrimselUnavailableError as exc:
        return (
            EXIT_PDP_UNAVAILABLE,
            {
                "ok": False,
                "phase": phase,
                "exit_code": EXIT_PDP_UNAVAILABLE,
                "error": str(exc),
                "code": exc.code,
                "status_code": exc.status_code,
            },
        )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="grimsel-inferrsi-hook",
        description="Grimsel PDP lifecycle hook enforcing InferRSI endorsement and promotion gates.",
    )
    parser.add_argument(
        "--input",
        dest="input_file",
        default=None,
        help="Path to JSON hook payload file (reads stdin when omitted).",
    )
    parser.add_argument(
        "--pdp-url",
        default=None,
        help="Override Grimsel dbox-server base URL.",
    )
    parser.add_argument(
        "--workspace",
        default=None,
        help="Override Grimsel workspace/group ID.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECS,
        help="HTTP request timeout in seconds (default: 10).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for `grimsel-inferrsi-hook`."""
    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_INPUT_ERROR

    try:
        if args.input_file is not None:
            raw_text = Path(args.input_file).read_text(encoding="utf-8")
        else:
            raw_text = sys.stdin.read()
        if not raw_text.strip():
            raise ValueError("empty JSON input")
        payload = json.loads(raw_text)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        out = {
            "ok": False,
            "exit_code": EXIT_INPUT_ERROR,
            "error": f"failed to read JSON hook payload: {exc}",
        }
        sys.stdout.write(json.dumps(out, sort_keys=True) + "\n")
        return EXIT_INPUT_ERROR

    code, out = handle_hook(
        payload,
        pdp_url_override=args.pdp_url,
        workspace_override=args.workspace,
        timeout=args.timeout,
    )
    sys.stdout.write(json.dumps(out, sort_keys=True) + "\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main())

"""Zero-dependency HTTP client and Dogwood event wire encoder for Grimsel dbox-server."""

from __future__ import annotations

from dataclasses import dataclass
import json
import socket
from typing import Any, Mapping, Sequence
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_TIMEOUT_SECS: float = 10.0
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class GrimselError(Exception):
    """Base error raised by the Grimsel HTTP client."""


class GrimselInputError(GrimselError):
    """Raised on invalid local inputs, URL syntax, or HTTP 400/404/413/415/422 responses."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        code: str | None = None,
        details: list[str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.details = list(details or [])


class GrimselPolicyError(GrimselError):
    """Raised fail-closed when dbox-server denies authorization, auth, or a taint transition."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        code: str | None = None,
        details: list[str] | None = None,
        decision_response: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.details = list(details or [])
        self.decision_response = decision_response


class GrimselUnavailableError(GrimselError):
    """Raised fail-closed when dbox-server is unreachable, timed out, poisoned, or returns 5xx."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        code: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code


@dataclass(frozen=True)
class EntityValue:
    """Typed Dogwood/Cedar entity reference encoded as `["e", [ty, id]]`."""

    ty: str
    id: str


def validate_pdp_url(raw_url: str) -> str:
    """Validate and normalize a Grimsel PDP base URL (http/https only, no query or fragment)."""
    if not isinstance(raw_url, str):
        raise GrimselInputError("PDP URL must be a string")
    trimmed = raw_url.strip()
    if not trimmed:
        raise GrimselInputError("PDP URL must not be empty")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in trimmed):
        raise GrimselInputError("PDP URL must not contain control characters")
    parsed = urllib.parse.urlsplit(trimmed)
    if parsed.scheme not in ("http", "https"):
        raise GrimselInputError(
            f"PDP URL scheme must be http or https, got {parsed.scheme!r}"
        )
    if not parsed.hostname:
        raise GrimselInputError(f"PDP URL must include a hostname: {trimmed!r}")
    if parsed.query or parsed.fragment:
        raise GrimselInputError("PDP URL must not contain query parameters or fragments")
    return trimmed.rstrip("/")


def _escape_cedar_id(raw: str) -> str:
    """Escape a Cedar entity ID string literal for UID formatting."""
    return (
        raw.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )


def encode_dogwood_value(value: Any) -> list[Any]:
    """Encode a Python value into Dogwood 1.2.0 tagged JSON wire format (`[tag, payload]`)."""
    if value is None:
        return ["z", None]
    if isinstance(value, bool):
        return ["b", value]
    if isinstance(value, int):
        return ["i", value]
    if isinstance(value, str):
        return ["s", value]
    if isinstance(value, EntityValue):
        return ["e", [value.ty, value.id]]
    if isinstance(value, Mapping):
        return ["o", {str(k): encode_dogwood_value(v) for k, v in value.items()}]
    if isinstance(value, (list, tuple)):
        return ["a", [encode_dogwood_value(item) for item in value]]
    raise GrimselInputError(
        f"Unsupported Dogwood value type: {type(value).__name__}"
    )


def build_dogwood_event(
    *,
    agent_id: str,
    workspace_id: str,
    action: str,
    kind: str,
    request_id: str,
    inputs: Mapping[str, Any],
    outputs: Mapping[str, Any] | None = None,
    namespace: Sequence[str] = ("Box", "Action"),
) -> dict[str, Any]:
    """Build a Dogwood 1.2.0 wire-format Event JSON object accepted by dbox-server."""
    clean_agent = agent_id.strip()
    clean_ws = workspace_id.strip() or "default"
    if not clean_agent:
        raise GrimselInputError("agent_id must be non-empty")
    if not action.strip():
        raise GrimselInputError("action must be non-empty")
    if kind not in ("request", "response", "error"):
        raise GrimselInputError(f"invalid event kind {kind!r}")
    if not request_id.strip():
        raise GrimselInputError("request_id must be non-empty")

    encoded_inputs = encode_dogwood_value(dict(inputs))
    logged: dict[str, Any] = {
        "requestId": ["s", request_id],
        "input": encoded_inputs,
    }
    context: dict[str, Any] = {
        "input": encoded_inputs,
    }
    if kind == "response" and outputs is not None:
        encoded_outputs = encode_dogwood_value(dict(outputs))
        logged["output"] = encoded_outputs
        context["output"] = encoded_outputs

    return {
        "action": {
            "namespace": list(namespace),
            "id": action,
        },
        "kind": kind,
        "principal": f'Box::Agent::"{_escape_cedar_id(clean_agent)}"',
        "resource": f'Box::Resource::"{_escape_cedar_id(clean_ws)}"',
        "logged": logged,
        "context": context,
        "entities": {},
        "parents": {},
    }


def build_fs_read_event(
    *,
    agent_id: str,
    workspace_id: str,
    request_id: str,
    path: str,
    operation: str = "read_content",
    kind: str = "request",
    result: str | None = None,
) -> dict[str, Any]:
    """Construct a `Box::Action::"fs:read"` Dogwood event."""
    outputs = (
        {"result": EntityValue("Box::FsResponseResult", result)}
        if kind == "response" and result is not None
        else None
    )
    return build_dogwood_event(
        agent_id=agent_id,
        workspace_id=workspace_id,
        action="fs:read",
        kind=kind,
        request_id=request_id,
        inputs={
            "path": path,
            "operation": EntityValue("Box::FsReadOperation", operation),
        },
        outputs=outputs,
    )


def build_fs_write_event(
    *,
    agent_id: str,
    workspace_id: str,
    request_id: str,
    path: str,
    operation: str = "write_content",
    kind: str = "request",
    result: str | None = None,
) -> dict[str, Any]:
    """Construct a `Box::Action::"fs:write"` Dogwood event."""
    outputs = (
        {"result": EntityValue("Box::FsResponseResult", result)}
        if kind == "response" and result is not None
        else None
    )
    return build_dogwood_event(
        agent_id=agent_id,
        workspace_id=workspace_id,
        action="fs:write",
        kind=kind,
        request_id=request_id,
        inputs={
            "path": path,
            "operation": EntityValue("Box::FsWriteOperation", operation),
        },
        outputs=outputs,
    )


def build_fs_move_event(
    *,
    agent_id: str,
    workspace_id: str,
    request_id: str,
    path: str,
    kind: str = "request",
    result: str | None = None,
) -> dict[str, Any]:
    """Construct a `Box::Action::"fs:move"` Dogwood event."""
    outputs = (
        {"result": EntityValue("Box::FsResponseResult", result)}
        if kind == "response" and result is not None
        else None
    )
    return build_dogwood_event(
        agent_id=agent_id,
        workspace_id=workspace_id,
        action="fs:move",
        kind=kind,
        request_id=request_id,
        inputs={
            "path": path,
            "operation": EntityValue("Box::FsMoveOperation", "rename"),
        },
        outputs=outputs,
    )


def build_fs_delete_event(
    *,
    agent_id: str,
    workspace_id: str,
    request_id: str,
    path: str,
    operation: str = "remove_file",
    kind: str = "request",
    result: str | None = None,
) -> dict[str, Any]:
    """Construct a `Box::Action::"fs:delete"` Dogwood event."""
    outputs = (
        {"result": EntityValue("Box::FsResponseResult", result)}
        if kind == "response" and result is not None
        else None
    )
    return build_dogwood_event(
        agent_id=agent_id,
        workspace_id=workspace_id,
        action="fs:delete",
        kind=kind,
        request_id=request_id,
        inputs={
            "path": path,
            "operation": EntityValue("Box::FsDeleteOperation", operation),
        },
        outputs=outputs,
    )


def build_http_request_event(
    *,
    agent_id: str,
    workspace_id: str,
    request_id: str,
    host: str,
    path: str = "/",
    method: str = "POST",
    port: int = 443,
    body_bytes: int = 0,
    intercepted: bool = True,
    kind: str = "request",
    status: int | None = None,
) -> dict[str, Any]:
    """Construct a `Box::Action::"http:request"` Dogwood event."""
    outputs = {"status": int(status)} if kind == "response" and status is not None else None
    return build_dogwood_event(
        agent_id=agent_id,
        workspace_id=workspace_id,
        action="http:request",
        kind=kind,
        request_id=request_id,
        inputs={
            "host": host,
            "port": int(port),
            "method": method,
            "path": path,
            "body_bytes": int(body_bytes),
            "intercepted": bool(intercepted),
        },
        outputs=outputs,
    )


def build_shell_exec_event(
    *,
    agent_id: str,
    workspace_id: str,
    request_id: str,
    command: str,
    program: str,
    cwd: str,
    arg1: str | None = None,
    arg2: str | None = None,
    arg_count: int = 0,
    kind: str = "request",
    status: int | None = None,
) -> dict[str, Any]:
    """Construct a `Box::Action::"shell:exec"` Dogwood event."""
    inputs: dict[str, Any] = {
        "command": command,
        "program": program,
        "arg_count": int(arg_count),
        "cwd": cwd,
    }
    if arg1 is not None:
        inputs["arg1"] = arg1
    if arg2 is not None:
        inputs["arg2"] = arg2
    outputs = {"status": int(status)} if kind == "response" and status is not None else None
    return build_dogwood_event(
        agent_id=agent_id,
        workspace_id=workspace_id,
        action="shell:exec",
        kind=kind,
        request_id=request_id,
        inputs=inputs,
        outputs=outputs,
    )


def _clean_envelope(envelope: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if not envelope:
        return None
    cleaned = {k: v for k, v in envelope.items() if v is not None}
    return cleaned or None


def _parse_api_error(raw_body: bytes) -> tuple[str | None, str, list[str]]:
    if not raw_body:
        return None, "empty error response", []
    try:
        parsed = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, raw_body.decode("utf-8", errors="replace").strip(), []
    if isinstance(parsed, dict) and isinstance(parsed.get("error"), dict):
        err = parsed["error"]
        code = err.get("code") if isinstance(err.get("code"), str) else None
        msg = err.get("message") if isinstance(err.get("message"), str) else str(parsed)
        raw_details = err.get("details")
        details = (
            [str(item) for item in raw_details]
            if isinstance(raw_details, list)
            else []
        )
        return code, msg, details
    return None, str(parsed), []


def _encode_path_segment(value: str, label: str) -> str:
    clean = value.strip()
    if not clean or "/" in clean or "\\" in clean or "\x00" in clean:
        raise GrimselInputError(f"invalid {label}: {value!r}")
    return urllib.parse.quote(clean, safe="")


class GrimselClient:
    """Fail-closed stdlib HTTP client for Grimsel dbox-server public HTTP API."""

    def __init__(
        self,
        base_url: str,
        *,
        token: str | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECS,
    ) -> None:
        self.base_url = validate_pdp_url(base_url)
        self.token = token.strip() if isinstance(token, str) and token.strip() else None
        if timeout <= 0:
            raise GrimselInputError("timeout must be positive")
        self.timeout = float(timeout)
        parsed = urllib.parse.urlsplit(self.base_url)
        self._is_loopback = (parsed.hostname or "").lower() in _LOOPBACK_HOSTS
        self._opener = (
            urllib.request.build_opener(urllib.request.ProxyHandler({}))
            if self._is_loopback
            else urllib.request.build_opener()
        )

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        body: Mapping[str, Any] | None = None,
        query: Mapping[str, Any] | None = None,
        token: str | None = None,
    ) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        if query:
            pairs = [
                (k, str(v))
                for k, v in query.items()
                if v is not None and str(v) != ""
            ]
            if pairs:
                url = f"{url}?{urllib.parse.urlencode(pairs)}"

        headers: dict[str, str] = {"Accept": "application/json"}
        effective_token = (
            token.strip()
            if isinstance(token, str) and token.strip()
            else self.token
        )
        if effective_token:
            headers["Authorization"] = f"Bearer {effective_token}"

        data: bytes | None = None
        if body is not None:
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            code, msg, details = _parse_api_error(raw)
            status = int(exc.code)
            if status in (401, 403, 409):
                raise GrimselPolicyError(
                    f"{method} {path} rejected (HTTP {status}, {code or 'ERROR'}): {msg}",
                    status_code=status,
                    code=code,
                    details=details,
                ) from exc
            if status in (400, 404, 413, 415, 422):
                raise GrimselInputError(
                    f"{method} {path} invalid request (HTTP {status}, {code or 'ERROR'}): {msg}",
                    status_code=status,
                    code=code,
                    details=details,
                ) from exc
            raise GrimselUnavailableError(
                f"{method} {path} unavailable (HTTP {status}, {code or 'ERROR'}): {msg}",
                status_code=status,
                code=code,
            ) from exc
        except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
            raise GrimselUnavailableError(
                f"{method} {path} connection failed: {exc}"
            ) from exc

        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise GrimselUnavailableError(
                f"{method} {path} returned invalid JSON: {exc}"
            ) from exc
        if not isinstance(parsed, dict):
            raise GrimselUnavailableError(
                f"{method} {path} returned unexpected JSON root type {type(parsed).__name__}"
            )
        return parsed

    def health(self) -> dict[str, Any]:
        """Call `GET /v1/health`."""
        return self._request_json("GET", "/v1/health")

    def verification_bundle(self, *, token: str | None = None) -> dict[str, Any]:
        """Call `GET /v1/verification/bundle` (requires Admin Key)."""
        return self._request_json("GET", "/v1/verification/bundle", token=token)

    def decide(
        self,
        event: Mapping[str, Any],
        *,
        envelope: Mapping[str, Any] | None = None,
        token: str | None = None,
    ) -> dict[str, Any]:
        """Call `POST /v1/decide`."""
        payload: dict[str, Any] = {"event": dict(event)}
        cleaned_env = _clean_envelope(envelope)
        if cleaned_env is not None:
            payload["envelope"] = cleaned_env
        return self._request_json("POST", "/v1/decide", body=payload, token=token)

    def record(
        self,
        event: Mapping[str, Any],
        *,
        envelope: Mapping[str, Any] | None = None,
        token: str | None = None,
    ) -> dict[str, Any]:
        """Call `POST /v1/record`."""
        payload: dict[str, Any] = {"event": dict(event)}
        cleaned_env = _clean_envelope(envelope)
        if cleaned_env is not None:
            payload["envelope"] = cleaned_env
        return self._request_json("POST", "/v1/record", body=payload, token=token)

    def endorse(
        self,
        *,
        object_id: str,
        content_sha256: str,
        remove_defects: Sequence[str],
        requester: str,
        reason: str,
        workspace_id: str | None = None,
        object_version: int | None = None,
        release_approval: str | None = None,
        delegation_permit: str | None = None,
        token: str | None = None,
    ) -> dict[str, Any]:
        """Call `POST /v1/taint/endorse`."""
        payload: dict[str, Any] = {
            "object_id": object_id,
            "content_sha256": content_sha256,
            "remove_defects": list(remove_defects),
            "requester": requester,
            "reason": reason,
        }
        if workspace_id is not None:
            payload["workspace_id"] = workspace_id
        if object_version is not None:
            payload["object_version"] = int(object_version)
        if release_approval is not None:
            payload["release_approval"] = release_approval
        if delegation_permit is not None:
            payload["delegation_permit"] = delegation_permit
        return self._request_json(
            "POST", "/v1/taint/endorse", body=payload, token=token
        )

    def declassify(
        self,
        *,
        object_id: str,
        content_sha256: str,
        from_label: Mapping[str, Sequence[str]],
        to_label: Mapping[str, Sequence[str]],
        requester: str,
        reason: str,
        workspace_id: str | None = None,
        object_version: int | None = None,
        release_approval: str | None = None,
        delegation_permit: str | None = None,
        token: str | None = None,
    ) -> dict[str, Any]:
        """Call `POST /v1/taint/declassify`."""
        payload: dict[str, Any] = {
            "object_id": object_id,
            "content_sha256": content_sha256,
            "from_label": {
                "conf": list(from_label.get("conf", ())),
                "integ": list(from_label.get("integ", ())),
            },
            "to_label": {
                "conf": list(to_label.get("conf", ())),
                "integ": list(to_label.get("integ", ())),
            },
            "requester": requester,
            "reason": reason,
        }
        if workspace_id is not None:
            payload["workspace_id"] = workspace_id
        if object_version is not None:
            payload["object_version"] = int(object_version)
        if release_approval is not None:
            payload["release_approval"] = release_approval
        if delegation_permit is not None:
            payload["delegation_permit"] = delegation_permit
        return self._request_json(
            "POST", "/v1/taint/declassify", body=payload, token=token
        )

    def create_key(
        self,
        *,
        agent_id: str,
        workspace_id: str = "default",
        require_delegation: bool = False,
        ttl_secs: int | None = None,
        note: str | None = None,
        roles: Sequence[str] | None = None,
        token: str | None = None,
    ) -> dict[str, Any]:
        """Call `POST /v1/keys` (requires Admin Key)."""
        payload: dict[str, Any] = {
            "agent_id": agent_id,
            "workspace_id": workspace_id,
            "require_delegation": bool(require_delegation),
        }
        if ttl_secs is not None:
            payload["ttl_secs"] = int(ttl_secs)
        if note is not None:
            payload["note"] = note
        if roles is not None:
            payload["roles"] = list(roles)
        return self._request_json("POST", "/v1/keys", body=payload, token=token)

    def revoke_key(self, key_id: str, *, token: str | None = None) -> dict[str, Any]:
        """Call `POST /v1/keys/{key_id}/revoke` (requires Admin Key)."""
        encoded = _encode_path_segment(key_id, "key_id")
        return self._request_json(
            "POST", f"/v1/keys/{encoded}/revoke", token=token
        )

    def issue_delegation(
        self,
        *,
        origin: str,
        task_id: str,
        to_agent: str,
        to_group: str,
        scopes: Sequence[str],
        max_hops: int = 1,
        max_fanout: int = 4,
        max_total: int = 16,
        ttl_secs: int = 3600,
        redelegate: bool = False,
        cross_group_allowed: bool = False,
        origin_group: str | None = None,
        parent_task_id: str | None = None,
        clearance: Sequence[str] | None = None,
        token: str | None = None,
    ) -> dict[str, Any]:
        """Call `POST /v1/delegate/root` (requires Admin Key)."""
        payload: dict[str, Any] = {
            "origin": origin,
            "task_id": task_id,
            "to_agent": to_agent,
            "to_group": to_group,
            "scopes": list(scopes),
            "max_hops": int(max_hops),
            "max_fanout": int(max_fanout),
            "max_total": int(max_total),
            "ttl_secs": int(ttl_secs),
            "redelegate": bool(redelegate),
            "cross_group_allowed": bool(cross_group_allowed),
        }
        if origin_group is not None:
            payload["origin_group"] = origin_group
        if parent_task_id is not None:
            payload["parent_task_id"] = parent_task_id
        if clearance is not None:
            payload["clearance"] = list(clearance)
        return self._request_json(
            "POST", "/v1/delegate/root", body=payload, token=token
        )

    def close_task(
        self,
        task_id: str,
        *,
        parent_task_id: str | None = None,
        token: str | None = None,
    ) -> dict[str, Any]:
        """Call `POST /v1/task/{task_id}/close` (requires Admin Key)."""
        encoded = _encode_path_segment(task_id, "task_id")
        body: dict[str, Any] | None = (
            {"parent_task_id": parent_task_id}
            if parent_task_id is not None
            else None
        )
        return self._request_json(
            "POST", f"/v1/task/{encoded}/close", body=body, token=token
        )

    def audit_decisions(
        self,
        *,
        decision: str | None = None,
        group_id: str | None = None,
        agent_id: str | None = None,
        action: str | None = None,
        policy_id: str | None = None,
        since_ts_ns: int | None = None,
        until_ts_ns: int | None = None,
        cursor: int | None = None,
        limit: int | None = None,
        token: str | None = None,
    ) -> dict[str, Any]:
        """Call `GET /v1/audit/decisions`."""
        return self._request_json(
            "GET",
            "/v1/audit/decisions",
            query={
                "decision": decision,
                "group_id": group_id,
                "agent_id": agent_id,
                "action": action,
                "policy_id": policy_id,
                "since_ts_ns": since_ts_ns,
                "until_ts_ns": until_ts_ns,
                "cursor": cursor,
                "limit": limit,
            },
            token=token,
        )

    def taint_state(
        self,
        *,
        agent_id: str | None = None,
        task_id: str | None = None,
        token: str | None = None,
    ) -> dict[str, Any]:
        """Call `GET /v1/taint/state`."""
        return self._request_json(
            "GET",
            "/v1/taint/state",
            query={"agent_id": agent_id, "task_id": task_id},
            token=token,
        )

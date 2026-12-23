"""InferRSI confinement backend plugin integrating Grimsel Box (`strands-box`) and dbox-server."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Mapping, Sequence

from .client import (
    DEFAULT_TIMEOUT_SECS,
    GrimselClient,
    GrimselError,
    GrimselInputError,
    GrimselPolicyError,
)
from .templates import path_is_within, render_box_toml, sanitize_box_name

DEFAULT_BOX_BIN = "strands-box"
ALLOWED_SESSION_ROLES = frozenset({"evolver", "sub-evolver"})
ROLE_KEY_ENV_VARS: dict[str, str] = {
    "evolver": "GRIMSEL_EVOLVER_KEY",
    "sub-evolver": "GRIMSEL_SUB_EVOLVER_KEY",
}

SENSITIVE_ENV_EXACT = frozenset(
    {
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "OPENROUTER_API_KEY",
        "DEEPSEEK_API_KEY",
        "MISTRAL_API_KEY",
        "GROQ_API_KEY",
        "XAI_API_KEY",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "GRIMSEL_ADMIN_KEY",
        "DBOX_ADMIN_TOKEN",
        "GRIMSEL_SCOPED_TOKEN",
        "DBOX_SCOPED_TOKEN",
        "DBOX_TOKEN",
        "GRIMSEL_DELEGATION_TOKEN",
        "DBOX_DELEGATION_TOKEN",
        "GRIMSEL_EVOLVER_KEY",
        "GRIMSEL_SUB_EVOLVER_KEY",
        "GRIMSEL_EVALUATOR_KEY",
        "GRIMSEL_PROMOTER_KEY",
        "GRIMSEL_REDACTOR_KEY",
        "GRIMSEL_DELEGATION_KEY",
        "GRIMSEL_APPROVAL_KEY",
    }
)

SENSITIVE_ENV_SUFFIXES = (
    "_API_KEY",
    "_SECRET",
    "_SECRET_KEY",
    "_TOKEN",
    "_PASSWORD",
    "_PASSWD",
    "_PRIVATE_KEY",
    "_CREDENTIAL",
    "_CREDENTIALS",
)

_BOX_CHILD_ALLOWED_EXACT = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "TMPDIR",
        "TEMP",
        "TMP",
        "LANG",
        "TZ",
        "TERM",
        "NO_COLOR",
        "COLORTERM",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "RUST_LOG",
        "RUST_BACKTRACE",
        "PYTHONPATH",
        "VIRTUAL_ENV",
        "PYTHONNOUSERSITE",
        "PYTHONDONTWRITEBYTECODE",
        "GRIMSEL_CONVERSATION_ID",
        "GRIMSEL_HEARTBEAT_INTERVAL_SECS",
    }
)

_BOX_CHILD_ALLOWED_PREFIXES = ("LC_", "XDG_")
_EGRESS_PROVIDER_ENV_VARS = ("OPENAI_API_KEY", "ANTHROPIC_API_KEY")


def is_sensitive_env_name(name: str) -> bool:
    """Return True if an environment variable name holds credentials that must never enter [agent.env]."""
    upper = name.strip().upper()
    if upper in SENSITIVE_ENV_EXACT:
        return True
    if (upper.startswith("GRIMSEL_") or upper.startswith("DBOX_")) and (
        upper.endswith("_KEY")
        or upper.endswith("_TOKEN")
        or upper.endswith("_SECRET")
    ):
        return True
    return any(upper.endswith(suffix) for suffix in SENSITIVE_ENV_SUFFIXES)


def filter_safe_sandbox_env(extra_env: Mapping[str, str] | None) -> dict[str, str]:
    """Strip any credential-bearing environment variables before writing `[agent.env]`."""
    if not extra_env:
        return {}
    return {
        str(k): str(v)
        for k, v in extra_env.items()
        if not is_sensitive_env_name(str(k))
    }


def resolve_pdp_url(
    pdp_url: str | None = None,
    *,
    default_url: str | None = None,
    env: Mapping[str, str] | None = None,
) -> str:
    """Resolve PDP URL: explicit -> instance default -> GRIMSEL_URL -> GRIMSEL_PDP_URL -> localhost."""
    host_env = env if env is not None else os.environ
    return (
        (pdp_url or "").strip()
        or (default_url or "").strip()
        or host_env.get("GRIMSEL_URL", "").strip()
        or host_env.get("GRIMSEL_PDP_URL", "").strip()
        or "http://127.0.0.1:8080"
    )


def resolve_group_id(
    group_id: str | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> str:
    """Resolve policy group/workspace ID: explicit -> GRIMSEL_WORKSPACE_ID -> GRIMSEL_GROUP_ID -> default."""
    host_env = env if env is not None else os.environ
    return (
        (group_id or "").strip()
        or host_env.get("GRIMSEL_WORKSPACE_ID", "").strip()
        or host_env.get("GRIMSEL_GROUP_ID", "").strip()
        or "default"
    )


def resolve_rsi_dirs(
    workspace: str | Path,
    *,
    target_dir: str | Path | None = None,
    knowledge_dir: str | Path | None = None,
    candidates_dir: str | Path | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[Path, Path, Path]:
    """Resolve target, knowledge, and candidates dirs: explicit -> GRIMSEL_RSI_*_DIR -> <workspace>/<sub >."""
    host_env = env if env is not None else os.environ
    ws_path = Path(workspace)

    def _pick(explicit: str | Path | None, env_var: str, subdir: str) -> Path:
        if explicit is not None and str(explicit).strip():
            return Path(str(explicit).strip())
        from_env = host_env.get(env_var, "").strip()
        if from_env:
            return Path(from_env)
        return ws_path / subdir

    return (
        _pick(target_dir, "GRIMSEL_RSI_TARGET_DIR", "target"),
        _pick(knowledge_dir, "GRIMSEL_RSI_KNOWLEDGE_DIR", "knowledge"),
        _pick(candidates_dir, "GRIMSEL_RSI_CANDIDATES_DIR", "candidates"),
    )


def resolve_scoped_token(
    *,
    role: str,
    scoped_token: str | None = None,
    env: Mapping[str, str] | None = None,
) -> str:
    """Resolve active session Agent Key: explicit -> GRIMSEL_SCOPED_TOKEN -> role-specific key."""
    host_env = env if env is not None else os.environ
    direct = (scoped_token or "").strip() or host_env.get(
        "GRIMSEL_SCOPED_TOKEN", ""
    ).strip()
    if direct:
        return direct
    role_env = ROLE_KEY_ENV_VARS.get(role)
    if role_env:
        return host_env.get(role_env, "").strip()
    return ""


@dataclass(frozen=True)
class RuntimeLayout:
    """Per-session runtime directories kept strictly outside the agent workspace."""

    runtime_root: Path
    cfg_dir: Path
    box_dir: Path
    home_dir: Path
    tmp_dir: Path


def _pick_runtime_parent_dir(workspace: Path, *, require_writable: bool) -> Path:
    ws_real = Path(os.path.realpath(workspace))
    candidates: list[Path] = [Path(tempfile.gettempdir())]
    for fallback in (Path("/tmp"), Path("/var/tmp")):
        if fallback not in candidates:
            candidates.append(fallback)
    if ws_real.parent != ws_real and ws_real.parent not in candidates:
        candidates.append(ws_real.parent)

    for candidate in candidates:
        cand_real = Path(os.path.realpath(candidate))
        if path_is_within(cand_real, ws_real):
            continue
        if require_writable:
            if cand_real.is_dir() and os.access(cand_real, os.W_OK | os.X_OK):
                return cand_real
        else:
            if cand_real.is_absolute():
                return cand_real

    raise GrimselInputError(
        f"unable to place Box runtime state outside workspace {ws_real}"
    )


def plan_runtime_layout(
    workspace: str | Path,
    *,
    agent_id: str = "rsi-evolver",
    create: bool = False,
) -> RuntimeLayout:
    """Plan (and optionally materialize with 0700 perms) Box state strictly outside `workspace`."""
    ws_path = Path(workspace)
    safe_agent = sanitize_box_name(agent_id)
    parent = _pick_runtime_parent_dir(ws_path, require_writable=create)

    if create:
        runtime_root = Path(
            tempfile.mkdtemp(
                prefix=f"grimsel-inferrsi-{safe_agent}-",
                dir=str(parent),
            )
        )
        os.chmod(runtime_root, 0o700)
    else:
        runtime_root = parent / f"grimsel-inferrsi-preview-{safe_agent}"

    cfg_dir = runtime_root / "cfg"
    box_dir = runtime_root / "box"
    home_dir = runtime_root / "home"
    tmp_dir = runtime_root / "tmp"

    if path_is_within(box_dir, ws_path):
        raise GrimselInputError(
            f"planned box_dir {box_dir} lies within workspace {ws_path}"
        )

    if create:
        for sub in (cfg_dir, box_dir, home_dir, tmp_dir):
            sub.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(sub, 0o700)

    return RuntimeLayout(
        runtime_root=runtime_root,
        cfg_dir=cfg_dir,
        box_dir=box_dir,
        home_dir=home_dir,
        tmp_dir=tmp_dir,
    )


def build_box_process_env(
    *,
    host_env: Mapping[str, str],
    pdp_url: str,
    agent_id: str,
    group_id: str,
    scoped_token: str = "",
    delegation_token: str = "",
    task_id: str | None = None,
) -> dict[str, str]:
    """Construct a strict allowlisted child environment for `strands-box`.

    Blocks all `GRIMSEL_*_KEY`, `DBOX_*_TOKEN`, admin keys, and unrelated role keys from
    entering the child process environment while preserving only the active session's
    scoped token, optional delegation token, active non-secret context, and egress keys.
    """
    proc_env: dict[str, str] = {}
    for key, val in host_env.items():
        if key in _BOX_CHILD_ALLOWED_EXACT or any(
            key.startswith(prefix) for prefix in _BOX_CHILD_ALLOWED_PREFIXES
        ):
            proc_env[key] = str(val)

    for provider_key in _EGRESS_PROVIDER_ENV_VARS:
        val = host_env.get(provider_key, "").strip()
        if val:
            proc_env[provider_key] = val

    proc_env["GRIMSEL_URL"] = pdp_url
    proc_env["GRIMSEL_AGENT_ID"] = agent_id
    proc_env["GRIMSEL_GROUP_ID"] = group_id
    proc_env["GRIMSEL_WORKSPACE_ID"] = group_id
    if scoped_token:
        proc_env["GRIMSEL_SCOPED_TOKEN"] = scoped_token
    if delegation_token:
        proc_env["GRIMSEL_DELEGATION_TOKEN"] = delegation_token
    if task_id:
        proc_env["GRIMSEL_TASK_ID"] = task_id

    return proc_env


def _format_safe_cleanup_error(exc: Exception) -> str:
    """Format an exception summary for cleanup warnings without disclosing secret values."""
    if isinstance(exc, GrimselError):
        parts = [exc.__class__.__name__]
        if exc.status_code is not None:
            parts.append(f"status={exc.status_code}")
        if exc.code:
            parts.append(f"code={exc.code}")
        return " ".join(parts)
    if isinstance(exc, OSError):
        detail = exc.strerror or (
            f"errno={exc.errno}" if exc.errno is not None else "os error"
        )
        return f"{exc.__class__.__name__}: {detail}"
    return exc.__class__.__name__


def write_private_toml(content: str, directory: Path, prefix: str = "box-rsi") -> Path:
    """Atomically write a runtime box.toml file with strict `0600` permissions."""
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    filename = f"{sanitize_box_name(prefix)}-{secrets.token_hex(8)}.toml"
    target = directory / filename
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(os.fspath(target), flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", closefd=True) as stream:
            fd = -1
            stream.write(content)
    finally:
        if fd >= 0:
            os.close(fd)
    return target


@dataclass(frozen=True)
class RunResult:
    """Outcome of executing a sandboxed InferRSI command through GrimselBoxBackend."""

    returncode: int
    stdout: str | None
    stderr: str | None
    agent_id: str
    role: str
    task_id: str | None
    key_id: str | None
    command: list[str]
    cleanup_warnings: tuple[str, ...] = ()


class GrimselBoxBackend:
    """InferRSI confinement backend delegating OS containment and IFC to Grimsel Box + dbox-server."""

    name: str = "grimsel-box"

    def __init__(
        self,
        *,
        pdp_url: str | None = None,
        box_bin: str | None = None,
        templates_dir: str | Path | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECS,
    ) -> None:
        self.pdp_url = pdp_url
        self.box_bin = box_bin
        self.templates_dir = templates_dir
        self.timeout = float(timeout)

    def resolve_box_binary(
        self,
        box_bin: str | None = None,
        *,
        env: Mapping[str, str] | None = None,
    ) -> str | None:
        """Resolve an executable `strands-box` binary path, or return None if unavailable."""
        effective_env = env if env is not None else os.environ
        candidate = (
            (box_bin or "").strip()
            or (self.box_bin or "").strip()
            or effective_env.get("GRIMSEL_BOX_BIN", "").strip()
            or DEFAULT_BOX_BIN
        )
        if "/" in candidate:
            path = Path(candidate)
            if path.is_file() and os.access(path, os.X_OK):
                return str(path)
            return None
        return shutil.which(candidate, path=effective_env.get("PATH"))

    def is_available(
        self,
        box_bin: str | None = None,
        *,
        env: Mapping[str, str] | None = None,
    ) -> bool:
        """Return True when the configured `strands-box` executable is installed and runnable."""
        return self.resolve_box_binary(box_bin, env=env) is not None

    def render_box_config(
        self,
        *,
        agent_id: str,
        workspace: str | Path,
        pdp_url: str | None = None,
        box_dir: str | Path | None = None,
        target_dir: str | Path | None = None,
        knowledge_dir: str | Path | None = None,
        candidates_dir: str | Path | None = None,
        group_id: str | None = None,
        home_dir: str | Path | None = None,
        tmp_dir: str | Path | None = None,
        command: Sequence[str] | None = None,
        extra_env: Mapping[str, str] | None = None,
        outer_env: Mapping[str, str] | None = None,
        inject_openai: bool | None = None,
        inject_anthropic: bool | None = None,
    ) -> str:
        """Render a secure `box.toml` with credential boundary injection and sanitized `[agent.env]`."""
        host_env = outer_env if outer_env is not None else os.environ
        effective_url = resolve_pdp_url(
            pdp_url, default_url=self.pdp_url, env=host_env
        )
        effective_group = resolve_group_id(group_id, env=host_env)
        ws_path = Path(workspace)

        if box_dir is None:
            layout = plan_runtime_layout(ws_path, agent_id=agent_id, create=False)
            eff_box_dir: str | Path = layout.box_dir
            eff_home_dir: str | Path | None = (
                home_dir if home_dir is not None else layout.home_dir
            )
            eff_tmp_dir: str | Path | None = (
                tmp_dir if tmp_dir is not None else layout.tmp_dir
            )
        else:
            eff_box_dir = box_dir
            eff_home_dir = home_dir
            eff_tmp_dir = tmp_dir

        eff_target, eff_knowledge, eff_candidates = resolve_rsi_dirs(
            ws_path,
            target_dir=target_dir,
            knowledge_dir=knowledge_dir,
            candidates_dir=candidates_dir,
            env=host_env,
        )

        use_openai = (
            bool(inject_openai)
            if inject_openai is not None
            else bool(host_env.get("OPENAI_API_KEY", "").strip())
        )
        use_anthropic = (
            bool(inject_anthropic)
            if inject_anthropic is not None
            else bool(host_env.get("ANTHROPIC_API_KEY", "").strip())
        )
        safe_env = filter_safe_sandbox_env(extra_env)

        return render_box_toml(
            agent_id=agent_id,
            workspace=ws_path,
            pdp_url=effective_url,
            box_dir=eff_box_dir,
            target_dir=eff_target,
            knowledge_dir=eff_knowledge,
            candidates_dir=eff_candidates,
            group_id=effective_group,
            home_dir=eff_home_dir,
            tmp_dir=eff_tmp_dir,
            command=command,
            extra_env=safe_env,
            inject_openai=use_openai,
            inject_anthropic=use_anthropic,
            templates_dir=self.templates_dir,
        )

    def run_command(
        self,
        command: Sequence[str],
        *,
        workspace: str | Path,
        role: str = "evolver",
        agent_id: str | None = None,
        group_id: str | None = None,
        task_id: str | None = None,
        target_dir: str | Path | None = None,
        knowledge_dir: str | Path | None = None,
        candidates_dir: str | Path | None = None,
        pdp_url: str | None = None,
        admin_key: str | None = None,
        scoped_token: str | None = None,
        delegation_permit: str | None = None,
        box_bin: str | None = None,
        ttl_secs: int = 3600,
        timeout: float | None = None,
        extra_env: Mapping[str, str] | None = None,
        outer_env: Mapping[str, str] | None = None,
        capture_output: bool = False,
    ) -> RunResult:
        """Launch a contained InferRSI agent command via `strands-box run --config ...`."""
        cmd_list = [str(part) for part in command]
        if not cmd_list or not cmd_list[0].strip():
            raise GrimselInputError("command must be a non-empty argument list")
        if role not in ALLOWED_SESSION_ROLES:
            raise GrimselInputError(
                f"role must be one of {sorted(ALLOWED_SESSION_ROLES)}, got {role!r}"
            )

        host_env = dict(outer_env if outer_env is not None else os.environ)
        resolved_bin = self.resolve_box_binary(box_bin, env=host_env)
        if resolved_bin is None:
            raise GrimselInputError(
                "strands-box executable not found; pass --box-bin or set GRIMSEL_BOX_BIN"
            )

        effective_url = resolve_pdp_url(
            pdp_url, default_url=self.pdp_url, env=host_env
        )
        effective_group = resolve_group_id(group_id, env=host_env)
        effective_agent = (
            agent_id.strip()
            if isinstance(agent_id, str) and agent_id.strip()
            else ("rsi-sub-evolver" if role == "sub-evolver" else "rsi-evolver")
        )
        effective_deleg = (
            (delegation_permit or "").strip()
            or host_env.get("GRIMSEL_DELEGATION_TOKEN", "").strip()
        )
        if role == "sub-evolver" and not effective_deleg:
            raise GrimselPolicyError(
                "sub-evolver sessions require a valid Delegation Permit (GRIMSEL_DELEGATION_TOKEN or --delegation-permit)"
            )

        effective_admin = (
            (admin_key or "").strip()
            or host_env.get("GRIMSEL_ADMIN_KEY", "").strip()
            or host_env.get("DBOX_ADMIN_TOKEN", "").strip()
        )
        effective_scoped = resolve_scoped_token(
            role=role, scoped_token=scoped_token, env=host_env
        )

        client: GrimselClient | None = None
        issued_key_id: str | None = None
        runtime_root: Path | None = None
        cfg_path: Path | None = None
        completed: subprocess.CompletedProcess[Any] | None = None
        cleanup_warnings: list[str] = []

        try:
            if not effective_scoped and effective_admin:
                client = GrimselClient(
                    effective_url, token=effective_admin, timeout=self.timeout
                )
                key_resp = client.create_key(
                    agent_id=effective_agent,
                    workspace_id=effective_group,
                    require_delegation=(role == "sub-evolver"),
                    ttl_secs=ttl_secs,
                    note=f"inferrsi:{role}:{task_id or 'session'}",
                    roles=[role],
                )
                issued_key_id = str(key_resp["key_id"])
                effective_scoped = str(key_resp["key"])

            ws_resolved = Path(workspace).resolve()
            layout = plan_runtime_layout(
                ws_resolved, agent_id=effective_agent, create=True
            )
            runtime_root = layout.runtime_root

            toml_text = self.render_box_config(
                agent_id=effective_agent,
                workspace=ws_resolved,
                pdp_url=effective_url,
                box_dir=layout.box_dir,
                target_dir=target_dir,
                knowledge_dir=knowledge_dir,
                candidates_dir=candidates_dir,
                group_id=effective_group,
                home_dir=layout.home_dir,
                tmp_dir=layout.tmp_dir,
                command=cmd_list,
                extra_env=extra_env,
                outer_env=host_env,
            )
            # Keep the 0600 runtime config strictly outside box_dir.
            cfg_path = write_private_toml(
                toml_text, layout.cfg_dir, prefix=effective_agent
            )

            proc_env = build_box_process_env(
                host_env=host_env,
                pdp_url=effective_url,
                agent_id=effective_agent,
                group_id=effective_group,
                scoped_token=effective_scoped,
                delegation_token=effective_deleg,
                task_id=task_id,
            )

            # Workload command and all arguments live once in `[agent].command`.
            box_argv = [resolved_bin, "run", "--config", str(cfg_path)]
            completed = subprocess.run(
                box_argv,
                env=proc_env,
                timeout=timeout,
                capture_output=capture_output,
                text=capture_output,
                check=False,
            )
        finally:
            if cfg_path is not None:
                try:
                    cfg_path.unlink(missing_ok=True)
                except OSError as exc:
                    msg = f"failed to remove runtime config {cfg_path.name}: {_format_safe_cleanup_error(exc)}"
                    cleanup_warnings.append(msg)
                    sys.stderr.write(f"grimsel-inferrsi: cleanup warning: {msg}\n")
            if runtime_root is not None:
                try:
                    shutil.rmtree(runtime_root)
                except OSError as exc:
                    msg = f"failed to remove runtime directory {runtime_root}: {_format_safe_cleanup_error(exc)}"
                    cleanup_warnings.append(msg)
                    sys.stderr.write(f"grimsel-inferrsi: cleanup warning: {msg}\n")
            if issued_key_id is not None and client is not None:
                try:
                    client.revoke_key(issued_key_id)
                except Exception as exc:
                    msg = f"failed to revoke ephemeral key {issued_key_id}: {_format_safe_cleanup_error(exc)}"
                    cleanup_warnings.append(msg)
                    sys.stderr.write(f"grimsel-inferrsi: cleanup warning: {msg}\n")

        assert completed is not None
        return RunResult(
            returncode=int(completed.returncode),
            stdout=completed.stdout if capture_output else None,
            stderr=completed.stderr if capture_output else None,
            agent_id=effective_agent,
            role=role,
            task_id=task_id,
            key_id=issued_key_id,
            command=cmd_list,
            cleanup_warnings=tuple(cleanup_warnings),
        )

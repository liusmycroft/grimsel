"""Unit tests for GrimselBoxBackend, template rendering, TOML safety, and launcher CLI."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import stat
import tempfile

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    import tomli as tomllib  # type: ignore[no-redef]

import pytest

from grimsel_inferrsi.backend import (
    GrimselBoxBackend,
    build_box_process_env,
    filter_safe_sandbox_env,
    is_sensitive_env_name,
    plan_runtime_layout,
    resolve_group_id,
    resolve_pdp_url,
    resolve_rsi_dirs,
    resolve_scoped_token,
    write_private_toml,
)
from grimsel_inferrsi.client import GrimselClient, GrimselInputError, GrimselPolicyError
from grimsel_inferrsi.launcher import main as launcher_main
from grimsel_inferrsi.templates import (
    BOX_TEMPLATE_PLACEHOLDERS,
    RESERVED_MANAGED_ENV_KEYS,
    load_box_template,
    load_policy_templates,
    load_registry_template,
    path_is_within,
    render_box_toml,
    sanitize_box_name,
    toml_escape_basic_string,
)

ALL_SENSITIVE_ROLE_AND_TOKEN_KEYS = (
    "GRIMSEL_ADMIN_KEY",
    "DBOX_ADMIN_TOKEN",
    "GRIMSEL_EVOLVER_KEY",
    "GRIMSEL_SUB_EVOLVER_KEY",
    "GRIMSEL_EVALUATOR_KEY",
    "GRIMSEL_PROMOTER_KEY",
    "GRIMSEL_REDACTOR_KEY",
    "GRIMSEL_DELEGATION_KEY",
    "GRIMSEL_APPROVAL_KEY",
    "GRIMSEL_CUSTOM_KEY",
    "DBOX_SCOPED_TOKEN",
    "DBOX_TOKEN",
    "DBOX_DELEGATION_TOKEN",
    "DBOX_CUSTOM_TOKEN",
)


def test_templates_are_present_and_valid_toml() -> None:
    registry_text = load_registry_template()
    assert "Global Registry" in registry_text.splitlines()[0]
    assert "World Registry" not in registry_text

    parsed_reg = tomllib.loads(registry_text)
    assert set(parsed_reg["roles"].keys()) == {
        "evolver",
        "sub-evolver",
        "harness-evaluator",
        "promoter",
        "rsi-redactor",
    }
    for parents in parsed_reg["roles"].values():
        assert parents == []

    agent_ids = {entry["id"] for entry in parsed_reg["agents"]}
    assert {
        "rsi-evolver",
        "rsi-sub-evolver",
        "rsi-evaluator",
        "rsi-promoter",
        "rsi-redactor",
        "rsi-evolver-*",
        "rsi-sub-*",
    }.issubset(agent_ids)

    policies = load_policy_templates()
    assert [name for name, _ in policies] == [
        "00-rsi-guardrails.dw",
        "10-role-evolver.dw",
        "11-role-evaluator.dw",
        "12-role-promoter.dw",
    ]

    box_tpl = load_box_template()
    for placeholder in BOX_TEMPLATE_PLACEHOLDERS:
        assert placeholder in box_tpl
    # Static box.rsi.toml must never hardcode Linux symlinks or non-canonical paths.
    parsed_box = tomllib.loads(box_tpl)
    fs = parsed_box["agent"]["filesystem"]
    assert "/usr/bin/python3" not in fs["exec"]
    assert "/bin/bash" not in fs["exec"]
    assert "/etc/resolv.conf" not in fs["read_file"]
    assert fs["exec"] == []


def test_render_box_toml_escapes_special_chars_and_rejects_injection(
    tmp_path: Path,
) -> None:
    # Paths with quotes and backslashes must remain valid TOML strings without breaking out.
    tricky_ws = '/tmp/ws-"quoted"'
    rendered = render_box_toml(
        agent_id='rsi-evolver-"1"',
        workspace=tricky_ws,
        pdp_url="http://127.0.0.1:8080",
        box_dir="/tmp/box-dir",
        target_dir="/tmp/target",
        knowledge_dir="/tmp/knowledge",
        candidates_dir="/tmp/candidates",
        group_id="ws-alpha",
        command=["python3", "-c", 'print("hello")'],
        extra_env={"SAFE_FLAG": 'value="quoted"'},
        inject_openai=True,
        inject_anthropic=True,
    )
    parsed = tomllib.loads(rendered)
    assert parsed["grimsel"]["agent_id"] == 'rsi-evolver-"1"'
    assert parsed["grimsel"]["url"] == "http://127.0.0.1:8080"
    assert parsed["agent"]["workspace"] == tricky_ws
    assert parsed["agent"]["command"] == ["python3", "-c", 'print("hello")']
    assert parsed["agent"]["env"]["SAFE_FLAG"] == 'value="quoted"'
    assert parsed["egress"]["openai"]["destinations"] == ["api.openai.com"]
    assert parsed["egress"]["openai"]["secret"]["ref"] == "env://OPENAI_API_KEY"
    assert parsed["egress"]["anthropic"]["destinations"] == ["api.anthropic.com"]
    assert parsed["egress"]["anthropic"]["secret"]["ref"] == "env://ANTHROPIC_API_KEY"
    assert parsed["egress"]["anthropic"]["secret"]["header"] == "x-api-key"

    # Dynamic exec resolution must emit canonical non-symlink real paths.
    exec_paths = parsed["agent"]["filesystem"]["exec"]
    py_which = shutil.which("python3")
    if py_which:
        py_real = os.path.realpath(py_which)
        assert exec_paths == [py_real]
        assert not Path(py_real).is_symlink()

    # Newline TOML injection must be rejected fail-closed.
    with pytest.raises(GrimselInputError):
        toml_escape_basic_string('safe"\n[egress.evil]\n')

    # Path traversal in rendered paths must be rejected.
    with pytest.raises(GrimselInputError):
        render_box_toml(
            agent_id="rsi-evolver",
            workspace="/tmp/ws/../etc",
            pdp_url="http://127.0.0.1:8080",
            box_dir="/tmp/box",
            target_dir="/tmp/target",
            knowledge_dir="/tmp/knowledge",
        )

    # box_dir inside workspace must be rejected to match strands-box contract.
    with pytest.raises(GrimselInputError):
        render_box_toml(
            agent_id="rsi-evolver",
            workspace=tmp_path / "ws",
            pdp_url="http://127.0.0.1:8080",
            box_dir=tmp_path / "ws" / ".grimsel-box-state",
            target_dir=tmp_path / "ws" / "target",
            knowledge_dir=tmp_path / "ws" / "knowledge",
        )

    assert len(sanitize_box_name("rsi-evolver-" + "x" * 64)) <= 32


def test_dynamic_exec_and_workspace_script_resolution(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    script = ws / "optimize_kernel.py"
    script.write_text("print('ok')\n", encoding="utf-8")
    (ws / "harness").mkdir()
    harness_script = ws / "harness" / "eval.py"
    harness_script.write_text("print('frozen')\n", encoding="utf-8")
    (ws / "private").mkdir()
    private_script = ws / "private" / "secret.py"
    private_script.write_text("print('secret')\n", encoding="utf-8")
    symlink_script = ws / "sneaky.py"
    symlink_script.symlink_to(harness_script)

    box_dir = tmp_path / "box-state"

    # 1. Echo executable resolves to canonical real path without adding any script.
    echo_which = shutil.which("echo")
    assert echo_which is not None
    echo_real = os.path.realpath(echo_which)
    rendered_echo = render_box_toml(
        agent_id="rsi-evolver",
        workspace=ws,
        pdp_url="http://127.0.0.1:8080",
        box_dir=box_dir,
        target_dir=ws / "target",
        knowledge_dir=ws / "knowledge",
        command=[echo_real, "hello"],
    )
    parsed_echo = tomllib.loads(rendered_echo)
    assert parsed_echo["agent"]["filesystem"]["exec"] == [echo_real]
    assert str(script.resolve()) not in parsed_echo["agent"]["filesystem"]["read_file"]

    # 2. Non-local command falls back cleanly in dry-run with empty exec list.
    rendered_nonlocal = render_box_toml(
        agent_id="rsi-evolver",
        workspace=ws,
        pdp_url="http://127.0.0.1:8080",
        box_dir=box_dir,
        target_dir=ws / "target",
        knowledge_dir=ws / "knowledge",
        command=["nonexistent-remote-agent-bin", "--run"],
    )
    parsed_nonlocal = tomllib.loads(rendered_nonlocal)
    assert parsed_nonlocal["agent"]["filesystem"]["exec"] == []

    # 3. Safe workspace script gets narrow read_file grant.
    rendered_script = render_box_toml(
        agent_id="rsi-evolver",
        workspace=ws,
        pdp_url="http://127.0.0.1:8080",
        box_dir=box_dir,
        target_dir=ws / "target",
        knowledge_dir=ws / "knowledge",
        command=["python3", "optimize_kernel.py", "--fast"],
    )
    parsed_script = tomllib.loads(rendered_script)
    assert os.path.realpath(script) in parsed_script["agent"]["filesystem"]["read_file"]

    # 4. Harness, private, and symlinked scripts MUST NOT get read_file grants.
    for blocked_arg in ("harness/eval.py", "private/secret.py", "sneaky.py"):
        rendered_blocked = render_box_toml(
            agent_id="rsi-evolver",
            workspace=ws,
            pdp_url="http://127.0.0.1:8080",
            box_dir=box_dir,
            target_dir=ws / "target",
            knowledge_dir=ws / "knowledge",
            command=["python3", blocked_arg],
        )
        parsed_blocked = tomllib.loads(rendered_blocked)
        read_files = parsed_blocked["agent"]["filesystem"]["read_file"]
        assert os.path.realpath(harness_script) not in read_files
        assert os.path.realpath(private_script) not in read_files
        assert str(symlink_script) not in read_files


def test_agent_env_merges_approved_overrides_and_rejects_reserved_keys() -> None:
    backend = GrimselBoxBackend(pdp_url="http://127.0.0.1:8080")
    rendered = backend.render_box_config(
        agent_id="rsi-evolver",
        workspace="/workspace",
        box_dir="/tmp/rsi-box-state",
        extra_env={
            "LANG": "en_US.UTF-8",
            "TERM": "dumb",
            "NO_COLOR": "0",
            "PATH": "/usr/bin:/bin",
            "RSI_ROUND_INDEX": "3",
        },
        outer_env={},
    )
    parsed = tomllib.loads(rendered)
    agent_env = parsed["agent"]["env"]
    assert agent_env["LANG"] == "en_US.UTF-8"
    assert agent_env["TERM"] == "dumb"
    assert agent_env["NO_COLOR"] == "0"
    assert agent_env["PATH"] == "/usr/bin:/bin"
    assert agent_env["RSI_ROUND_INDEX"] == "3"

    for reserved_key in sorted(RESERVED_MANAGED_ENV_KEYS):
        with pytest.raises(GrimselInputError, match=reserved_key):
            backend.render_box_config(
                agent_id="rsi-evolver",
                workspace="/workspace",
                box_dir="/tmp/rsi-box-state",
                extra_env={reserved_key: "/tmp/override"},
                outer_env={},
            )


def test_secrets_never_enter_agent_env_or_box_child_env() -> None:
    for key in (
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GRIMSEL_SCOPED_TOKEN",
        "CUSTOM_SERVICE_TOKEN",
        *ALL_SENSITIVE_ROLE_AND_TOKEN_KEYS,
    ):
        assert is_sensitive_env_name(key), f"expected {key} to be classified sensitive"
    assert not is_sensitive_env_name("RSI_ROUND_INDEX")
    assert not is_sensitive_env_name("LANG")

    dirty_env = {
        key: f"secret-val-{idx}"
        for idx, key in enumerate(
            ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", *ALL_SENSITIVE_ROLE_AND_TOKEN_KEYS)
        )
    }
    dirty_env["RSI_ROUND_INDEX"] = "3"
    assert filter_safe_sandbox_env(dirty_env) == {"RSI_ROUND_INDEX": "3"}

    backend = GrimselBoxBackend(pdp_url="http://127.0.0.1:8080")
    rendered = backend.render_box_config(
        agent_id="rsi-evolver",
        workspace="/workspace",
        box_dir="/tmp/rsi-box-state",
        extra_env={
            **dirty_env,
            "GRIMSEL_SCOPED_TOKEN": "scoped-must-not-leak",
            "SAFE_OPTION": "enabled",
        },
        outer_env={
            "OPENAI_API_KEY": "dummy-outer-openai-val",
            "ANTHROPIC_API_KEY": "dummy-outer-anthropic-val",
        },
    )
    parsed = tomllib.loads(rendered)
    agent_env = parsed["agent"]["env"]
    for forbidden in (
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GRIMSEL_SCOPED_TOKEN",
        *ALL_SENSITIVE_ROLE_AND_TOKEN_KEYS,
    ):
        assert forbidden not in agent_env
    assert agent_env["SAFE_OPTION"] == "enabled"
    assert "dummy-outer-openai-val" not in rendered
    assert "dummy-outer-anthropic-val" not in rendered
    for secret_val in dirty_env.values():
        if secret_val != "3":
            assert secret_val not in rendered
    assert "openai" in parsed["egress"]
    assert "anthropic" in parsed["egress"]

    # Child proc_env allowlist must strip all role/admin/dbox keys and unrelated secrets.
    proc_env = build_box_process_env(
        host_env={
            "PATH": "/usr/bin:/bin",
            "HOME": "/tmp/test-home",
            "OPENAI_API_KEY": "dummy-provider-openai-val",
            "ANTHROPIC_API_KEY": "dummy-provider-anthropic-val",
            "AWS_SECRET_ACCESS_KEY": "aws-secret-must-not-pass",
            "GITHUB_TOKEN": "gh-token-must-not-pass",
            **{key: f"val-{key}" for key in ALL_SENSITIVE_ROLE_AND_TOKEN_KEYS},
        },
        pdp_url="http://127.0.0.1:9090",
        agent_id="rsi-evolver",
        group_id="rsi-prod",
        scoped_token="active-evolver-token",
        delegation_token="",
        task_id="task-42",
    )
    for forbidden in (
        "AWS_SECRET_ACCESS_KEY",
        "GITHUB_TOKEN",
        *ALL_SENSITIVE_ROLE_AND_TOKEN_KEYS,
    ):
        assert forbidden not in proc_env, f"{forbidden} leaked into strands-box proc_env"
    assert proc_env["GRIMSEL_SCOPED_TOKEN"] == "active-evolver-token"
    assert proc_env["GRIMSEL_URL"] == "http://127.0.0.1:9090"
    assert proc_env["GRIMSEL_GROUP_ID"] == "rsi-prod"
    assert proc_env["GRIMSEL_WORKSPACE_ID"] == "rsi-prod"
    assert proc_env["GRIMSEL_AGENT_ID"] == "rsi-evolver"
    assert proc_env["GRIMSEL_TASK_ID"] == "task-42"
    assert proc_env["OPENAI_API_KEY"] == "dummy-provider-openai-val"
    assert proc_env["ANTHROPIC_API_KEY"] == "dummy-provider-anthropic-val"


def test_rsi_env_resolution_priorities() -> None:
    # PDP URL: explicit -> self.pdp_url -> GRIMSEL_URL -> GRIMSEL_PDP_URL -> default
    assert (
        resolve_pdp_url(
            "http://explicit:1",
            default_url="http://inst:2",
            env={"GRIMSEL_URL": "http://u:3", "GRIMSEL_PDP_URL": "http://p:4"},
        )
        == "http://explicit:1"
    )
    assert (
        resolve_pdp_url(
            None,
            default_url="http://inst:2",
            env={"GRIMSEL_URL": "http://u:3", "GRIMSEL_PDP_URL": "http://p:4"},
        )
        == "http://inst:2"
    )
    assert (
        resolve_pdp_url(
            None,
            env={"GRIMSEL_URL": "http://u:3", "GRIMSEL_PDP_URL": "http://p:4"},
        )
        == "http://u:3"
    )
    assert (
        resolve_pdp_url(None, env={"GRIMSEL_PDP_URL": "http://p:4"}) == "http://p:4"
    )
    assert resolve_pdp_url(None, env={}) == "http://127.0.0.1:8080"

    # Group ID: explicit -> GRIMSEL_WORKSPACE_ID -> GRIMSEL_GROUP_ID -> default
    assert (
        resolve_group_id(
            "explicit-ws",
            env={"GRIMSEL_WORKSPACE_ID": "env-ws", "GRIMSEL_GROUP_ID": "env-grp"},
        )
        == "explicit-ws"
    )
    assert (
        resolve_group_id(
            None,
            env={"GRIMSEL_WORKSPACE_ID": "env-ws", "GRIMSEL_GROUP_ID": "env-grp"},
        )
        == "env-ws"
    )
    assert resolve_group_id(None, env={"GRIMSEL_GROUP_ID": "env-grp"}) == "env-grp"
    assert resolve_group_id(None, env={}) == "default"

    # RSI dirs: explicit -> GRIMSEL_RSI_*_DIR -> <workspace>/<subdir>
    t, k, c = resolve_rsi_dirs(
        "/workspace",
        env={
            "GRIMSEL_RSI_TARGET_DIR": "/data/rsi/target",
            "GRIMSEL_RSI_KNOWLEDGE_DIR": "/data/rsi/knowledge",
            "GRIMSEL_RSI_CANDIDATES_DIR": "/data/rsi/candidates",
        },
    )
    assert (t, k, c) == (
        Path("/data/rsi/target"),
        Path("/data/rsi/knowledge"),
        Path("/data/rsi/candidates"),
    )
    t2, k2, c2 = resolve_rsi_dirs(
        "/workspace",
        target_dir="/override/target",
        env={"GRIMSEL_RSI_TARGET_DIR": "/data/rsi/target"},
    )
    assert (t2, k2, c2) == (
        Path("/override/target"),
        Path("/workspace/knowledge"),
        Path("/workspace/candidates"),
    )

    # Scoped token: explicit -> GRIMSEL_SCOPED_TOKEN -> role-specific key -> ""
    role_env = {
        "GRIMSEL_EVOLVER_KEY": "evolver-k",
        "GRIMSEL_SUB_EVOLVER_KEY": "sub-evolver-k",
    }
    assert (
        resolve_scoped_token(
            role="evolver",
            scoped_token="explicit-tok",
            env={"GRIMSEL_SCOPED_TOKEN": "scoped-tok", **role_env},
        )
        == "explicit-tok"
    )
    assert (
        resolve_scoped_token(
            role="evolver",
            env={"GRIMSEL_SCOPED_TOKEN": "scoped-tok", **role_env},
        )
        == "scoped-tok"
    )
    assert resolve_scoped_token(role="evolver", env=role_env) == "evolver-k"
    assert resolve_scoped_token(role="sub-evolver", env=role_env) == "sub-evolver-k"
    assert resolve_scoped_token(role="evolver", env={}) == ""


def test_write_private_toml_sets_0600_and_backend_run_command_lifecycle(
    tmp_path: Path,
) -> None:
    cfg_dir = tmp_path / "cfg"
    cfg_path = write_private_toml('name = "test"\n', cfg_dir, prefix="rsi-test")
    assert stat.S_IMODE(cfg_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(cfg_dir.stat().st_mode) == 0o700

    # Create a fake strands-box executable that validates the generated 0600 config, argv, & env.
    report_file = tmp_path / "box-report.json"
    fake_box = tmp_path / "strands-box"
    fake_box.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, stat, sys\n"
        "try:\n"
        "    import tomllib\n"
        "except ModuleNotFoundError:\n"
        "    import tomli as tomllib\n"
        "args = sys.argv[1:]\n"
        "cfg_idx = args.index('--config') + 1\n"
        "cfg_path = args[cfg_idx]\n"
        "mode = stat.S_IMODE(os.stat(cfg_path).st_mode)\n"
        "with open(cfg_path, 'rb') as f:\n"
        "    parsed = tomllib.load(f)\n"
        "report = {\n"
        "    'args': args,\n"
        "    'cfg_path': cfg_path,\n"
        "    'cfg_mode': oct(mode),\n"
        "    'cfg_inside_box_dir': cfg_path.startswith(parsed['box_dir']),\n"
        "    'command': parsed['agent']['command'],\n"
        "    'group_id': parsed['grimsel']['group_id'],\n"
        "    'pdp_url': parsed['grimsel']['url'],\n"
        "    'target_dir': parsed['agent']['env']['RSI_TARGET_DIR'],\n"
        "    'knowledge_dir': parsed['agent']['env']['RSI_KNOWLEDGE_DIR'],\n"
        "    'candidates_dir': parsed['agent']['env']['RSI_CANDIDATES_DIR'],\n"
        "    'scoped_token': os.environ.get('GRIMSEL_SCOPED_TOKEN', ''),\n"
        "    'has_deleg_env': bool(os.environ.get('GRIMSEL_DELEGATION_TOKEN')),\n"
        "    'has_openai_egress': 'openai' in parsed.get('egress', {}),\n"
        "    'openai_in_agent_env': 'OPENAI_API_KEY' in parsed['agent']['env'],\n"
        "    'agent_id': parsed['grimsel']['agent_id'],\n"
        "    'env_keys': sorted(os.environ.keys()),\n"
        "}\n"
        f"with open({str(report_file)!r}, 'w', encoding='utf-8') as out:\n"
        "    json.dump(report, out)\n"
        "print('sandbox-ok')\n",
        encoding="utf-8",
    )
    fake_box.chmod(0o755)

    ws = tmp_path / "workspace"
    ws.mkdir()

    backend = GrimselBoxBackend(box_bin=str(fake_box))
    assert backend.is_available() is True

    # sub-evolver without delegation permit must fail closed before launching box.
    with pytest.raises(GrimselPolicyError):
        backend.run_command(
            ["echo", "hi"],
            workspace=ws,
            role="sub-evolver",
            outer_env={"PATH": os.environ.get("PATH", "")},
        )

    # Launch sub-evolver using sourced rsi.env variables (role key, workspace ID, PDP URL, dirs).
    # Verify NO trailing `-- *cmd_list` duplication and strict stripping of ALL other role/admin keys.
    sourced_env = {
        "PATH": os.environ.get("PATH", ""),
        "GRIMSEL_PDP_URL": "http://127.0.0.1:9191",
        "GRIMSEL_WORKSPACE_ID": "rsi-prod",
        "GRIMSEL_GROUP_ID": "rsi-prod-fallback",
        "GRIMSEL_RSI_TARGET_DIR": "/data/rsi/target",
        "GRIMSEL_RSI_KNOWLEDGE_DIR": "/data/rsi/knowledge",
        "GRIMSEL_RSI_CANDIDATES_DIR": "/data/rsi/candidates",
        "OPENAI_API_KEY": "dummy-sourced-openai-val",
        "GRIMSEL_ADMIN_KEY": "admin-must-be-stripped",
        "DBOX_ADMIN_TOKEN": "dbox-admin-must-be-stripped",
        "GRIMSEL_EVOLVER_KEY": "evolver-must-be-stripped",
        "GRIMSEL_SUB_EVOLVER_KEY": "tok-sub-from-role-env",
        "GRIMSEL_EVALUATOR_KEY": "eval-must-be-stripped",
        "GRIMSEL_PROMOTER_KEY": "prom-must-be-stripped",
        "GRIMSEL_REDACTOR_KEY": "redact-must-be-stripped",
        "GRIMSEL_DELEGATION_KEY": "deleg-key-must-be-stripped",
        "GRIMSEL_APPROVAL_KEY": "appr-key-must-be-stripped",
        "DBOX_SCOPED_TOKEN": "dbox-scoped-must-be-stripped",
        "DBOX_TOKEN": "dbox-tok-must-be-stripped",
    }

    cmd_with_spaces_and_flags = [
        "python3",
        "-c",
        "import sys; print(sys.argv[1:])",
        "a b",
        "--flag",
    ]
    res = backend.run_command(
        cmd_with_spaces_and_flags,
        workspace=ws,
        role="sub-evolver",
        task_id="task-sub-1",
        delegation_permit="perm-abc-456",
        outer_env=sourced_env,
        capture_output=True,
    )
    assert res.returncode == 0
    assert res.key_id is None  # Role key was present, so admin auto-issuance was NOT used.
    assert res.cleanup_warnings == ()
    assert "sandbox-ok" in (res.stdout or "")
    report = json.loads(report_file.read_text(encoding="utf-8"))
    # argv passed to strands-box must NOT duplicate workload arguments after `--`.
    assert report["args"] == ["run", "--config", report["cfg_path"]]
    assert "--" not in report["args"]
    assert report["command"] == cmd_with_spaces_and_flags
    assert report["cfg_mode"] == "0o600"
    assert report["cfg_inside_box_dir"] is False
    assert report["group_id"] == "rsi-prod"
    assert report["pdp_url"] == "http://127.0.0.1:9191"
    assert report["target_dir"] == "/data/rsi/target"
    assert report["knowledge_dir"] == "/data/rsi/knowledge"
    assert report["candidates_dir"] == "/data/rsi/candidates"
    assert report["scoped_token"] == "tok-sub-from-role-env"
    assert report["has_deleg_env"] is True
    assert report["has_openai_egress"] is True
    assert report["openai_in_agent_env"] is False
    assert report["agent_id"] == "rsi-sub-evolver"
    for stripped in ALL_SENSITIVE_ROLE_AND_TOKEN_KEYS:
        assert stripped not in report["env_keys"], f"{stripped} leaked into child env"


def test_backend_cleanup_protects_key_issuance_and_reports_failures_safely(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ws = tmp_path / "workspace"
    ws.mkdir()
    fake_box = tmp_path / "strands-box"
    fake_box.write_text("#!/usr/bin/env python3\nprint('ok')\n", encoding="utf-8")
    fake_box.chmod(0o755)

    secret_admin = "super-secret-admin-99999"
    secret_ephemeral = "super-secret-ephemeral-88888"
    revoked: list[str] = []

    def fake_create_key(self, **kwargs):
        return {"key_id": "key-ephem-1", "key": secret_ephemeral}

    def fake_revoke_key(self, key_id: str, **kwargs):
        revoked.append(key_id)
        return {"revoked": True}

    monkeypatch.setattr(GrimselClient, "create_key", fake_create_key)
    monkeypatch.setattr(GrimselClient, "revoke_key", fake_revoke_key)

    backend = GrimselBoxBackend(pdp_url="http://127.0.0.1:8080", box_bin=str(fake_box))

    # Case 1: Exception after key issuance (during render_box_config) MUST still revoke key & clean up.
    created_roots: list[Path] = []
    real_plan = plan_runtime_layout

    def tracking_plan(workspace, *, agent_id="rsi-evolver", create=False):
        layout = real_plan(workspace, agent_id=agent_id, create=create)
        if create:
            created_roots.append(layout.runtime_root)
        return layout

    monkeypatch.setattr("grimsel_inferrsi.backend.plan_runtime_layout", tracking_plan)

    with pytest.raises(GrimselInputError):
        backend.run_command(
            ["/usr/bin/echo", "boom"],
            workspace=ws,
            role="evolver",
            admin_key=secret_admin,
            extra_env={"HOME": "/illegal/override"},
            outer_env={"PATH": os.environ.get("PATH", "")},
        )
    assert revoked == ["key-ephem-1"]
    assert created_roots and not created_roots[0].exists()

    # Case 2: Revocation failure during cleanup MUST be reported to stderr and RunResult.cleanup_warnings
    # without disclosing any secret values.
    def failing_revoke(self, key_id: str, **kwargs):
        raise RuntimeError(f"backend error leaking {secret_admin} {secret_ephemeral}")

    monkeypatch.setattr(GrimselClient, "revoke_key", failing_revoke)
    res = backend.run_command(
        ["/usr/bin/echo", "ok"],
        workspace=ws,
        role="evolver",
        admin_key=secret_admin,
        outer_env={"PATH": os.environ.get("PATH", "")},
        capture_output=True,
    )
    assert res.returncode == 0
    assert res.key_id == "key-ephem-1"
    assert len(res.cleanup_warnings) == 1
    assert "key-ephem-1" in res.cleanup_warnings[0]
    assert secret_admin not in res.cleanup_warnings[0]
    assert secret_ephemeral not in res.cleanup_warnings[0]
    stderr_out = capsys.readouterr().err
    assert "cleanup warning" in stderr_out
    assert "key-ephem-1" in stderr_out
    assert secret_admin not in stderr_out
    assert secret_ephemeral not in stderr_out


def test_launcher_dry_run_config_uses_env_parity_and_external_box_dir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ws = tmp_path / "rsi-ws"
    ws.mkdir()
    monkeypatch.setenv("GRIMSEL_WORKSPACE_ID", "rsi-prod")
    monkeypatch.setenv("GRIMSEL_GROUP_ID", "rsi-group-fallback")
    monkeypatch.setenv("GRIMSEL_PDP_URL", "http://127.0.0.1:9444")
    monkeypatch.delenv("GRIMSEL_URL", raising=False)
    monkeypatch.setenv("GRIMSEL_RSI_TARGET_DIR", "/data/custom/target")
    monkeypatch.setenv("GRIMSEL_RSI_KNOWLEDGE_DIR", "/data/custom/knowledge")
    monkeypatch.setenv("GRIMSEL_RSI_CANDIDATES_DIR", "/data/custom/candidates")

    rc = launcher_main(
        [
            "--role",
            "evolver",
            "--workspace",
            str(ws),
            "--dry-run-config",
            "--",
            "python3",
            "optimize.py",
        ]
    )
    assert rc == 0
    rendered = capsys.readouterr().out
    parsed = tomllib.loads(rendered)
    assert parsed["grimsel"]["agent_id"] == "rsi-evolver"
    assert parsed["grimsel"]["group_id"] == "rsi-prod"
    assert parsed["grimsel"]["url"] == "http://127.0.0.1:9444"
    assert parsed["agent"]["command"] == ["python3", "optimize.py"]
    assert parsed["agent"]["env"]["RSI_TARGET_DIR"] == "/data/custom/target"
    assert parsed["agent"]["env"]["RSI_KNOWLEDGE_DIR"] == "/data/custom/knowledge"
    assert parsed["agent"]["env"]["RSI_CANDIDATES_DIR"] == "/data/custom/candidates"
    # box_dir MUST stay strictly outside workspace.
    assert not path_is_within(parsed["box_dir"], ws)

    # Even when workspace == TMPDIR, dry-run box_dir MUST still stay outside workspace.
    monkeypatch.setenv("TMPDIR", str(ws))
    tempfile.tempdir = None
    try:
        rc2 = launcher_main(
            [
                "--workspace",
                str(ws),
                "--group-id",
                "explicit-cli-group",
                "--dry-run-config",
                "--",
                "/usr/bin/echo",
                "hello",
            ]
        )
        assert rc2 == 0
        parsed2 = tomllib.loads(capsys.readouterr().out)
        assert parsed2["grimsel"]["group_id"] == "explicit-cli-group"
        assert not path_is_within(parsed2["box_dir"], ws)
    finally:
        tempfile.tempdir = None

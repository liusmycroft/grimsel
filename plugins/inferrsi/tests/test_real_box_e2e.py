"""Real `strands-box` and standalone wheel-packaging end-to-end tests."""

from __future__ import annotations

import glob
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time
from typing import Any
import zipfile

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    import tomli as tomllib  # type: ignore[no-redef]

import pytest

from grimsel_inferrsi.backend import GrimselBoxBackend
from grimsel_inferrsi.client import GrimselClient
from grimsel_inferrsi.templates import get_templates_dir, path_is_within

ADMIN_KEY = "e2e-realbox-admin-key-0123456789abcdef"
DELEG_KEY = "k1=e2e-realbox-delegation-key-0123456789abcdef"
WORKSPACE_ID = "rsi-prod"
PLUGIN_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PLUGIN_ROOT / "src"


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
    pytest.skip("dbox-server binary not available")


def _find_strands_box_bin() -> Path:
    env_bin = os.environ.get("GRIMSEL_BOX_BIN", "").strip()
    if env_bin:
        candidate = Path(env_bin)
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    # Sibling checkout: <parent>/grimsel-box/target/{debug,release}/strands-box
    parent_root = Path(__file__).resolve().parents[4]
    for rel in (
        "grimsel-box/target/debug/strands-box",
        "grimsel-box/target/release/strands-box",
    ):
        candidate = parent_root / rel
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    which_bin = shutil.which("strands-box")
    if which_bin:
        return Path(which_bin)
    pytest.skip("strands-box binary not available")


def _alloc_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.fixture(scope="module")
def real_box_env(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    box_bin = _find_strands_box_bin()
    dbox_bin = _find_dbox_server_bin()
    templates_dir = get_templates_dir()

    port = _alloc_free_port()
    listen = f"127.0.0.1:{port}"
    url = f"http://{listen}"
    ws_dir = tmp_path_factory.mktemp("realbox_ws")
    for sub in ("target", "candidates", "harness", "knowledge", "delivery", "private"):
        (ws_dir / sub).mkdir(parents=True, exist_ok=True)

    proc = subprocess.Popen(
        [
            str(dbox_bin),
            "--listen",
            listen,
            "--ephemeral",
            "--registry",
            str(templates_dir / "registry.toml"),
            "--policy-dir",
            str(templates_dir / "policies"),
            "--admin-key",
            ADMIN_KEY,
            "--delegation-key",
            DELEG_KEY,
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
            if admin_client.health().get("status") == "ok":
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
        ("rsi-sub-evolver", True),
        ("rsi-evaluator", False),
        ("rsi-promoter", False),
        ("rsi-redactor", False),
    ]:
        keys[agent_id] = admin_client.create_key(
            agent_id=agent_id,
            workspace_id=WORKSPACE_ID,
            require_delegation=require_deleg,
            ttl_secs=3600,
            note=f"realbox-{agent_id}",
        )

    sourced_env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        "GRIMSEL_URL": url,
        "GRIMSEL_PDP_URL": url,
        "GRIMSEL_WORKSPACE_ID": WORKSPACE_ID,
        "GRIMSEL_GROUP_ID": WORKSPACE_ID,
        "GRIMSEL_EVOLVER_KEY": keys["rsi-evolver"]["key"],
        "GRIMSEL_SUB_EVOLVER_KEY": keys["rsi-sub-evolver"]["key"],
        "GRIMSEL_EVALUATOR_KEY": keys["rsi-evaluator"]["key"],
        "GRIMSEL_PROMOTER_KEY": keys["rsi-promoter"]["key"],
        "GRIMSEL_REDACTOR_KEY": keys["rsi-redactor"]["key"],
        "GRIMSEL_BOX_BIN": str(box_bin),
    }

    try:
        yield {
            "box_bin": box_bin,
            "url": url,
            "admin_client": admin_client,
            "workspace_dir": ws_dir,
            "sourced_env": sourced_env,
        }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def test_real_box_echo_single_argv_with_sourced_env(
    real_box_env: dict[str, Any],
) -> None:
    """Run `/usr/bin/echo` under real `strands-box` and verify exact un-duplicated argv."""
    echo_bin = shutil.which("echo")
    assert echo_bin is not None
    ws_dir: Path = real_box_env["workspace_dir"]
    sourced_env: dict[str, str] = dict(real_box_env["sourced_env"])

    backend = GrimselBoxBackend()
    res = backend.run_command(
        [echo_bin, "hello", "a b", "--flag"],
        workspace=ws_dir,
        role="evolver",
        outer_env=sourced_env,
        capture_output=True,
        timeout=20.0,
    )
    assert res.returncode == 0, f"stderr={res.stderr!r}"
    assert res.key_id is None
    assert res.cleanup_warnings == ()
    assert res.stdout == "hello a b --flag\n"

    # Also invoke through the CLI launcher subprocess with sourced rsi.env and NO GRIMSEL_ADMIN_KEY.
    cli_env = dict(sourced_env)
    cli_env["PYTHONPATH"] = str(SRC_DIR)
    cli_env["PYTHONDONTWRITEBYTECODE"] = "1"
    cli_env.pop("GRIMSEL_ADMIN_KEY", None)
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "grimsel_inferrsi.launcher",
            "--workspace",
            str(ws_dir),
            "--",
            echo_bin,
            "hello",
            "a b",
            "--flag",
        ],
        env=cli_env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr!r}"
    assert proc.stdout == "hello a b --flag\n"


def test_real_box_python3_inline_script_and_sub_evolver(
    real_box_env: dict[str, Any],
) -> None:
    """Run Python inline, workspace script, and delegated sub-evolver under real `strands-box`."""
    ws_dir: Path = real_box_env["workspace_dir"]
    sourced_env: dict[str, str] = dict(real_box_env["sourced_env"])
    admin_client: GrimselClient = real_box_env["admin_client"]

    backend = GrimselBoxBackend()

    # 1. Inline python3 -c with spaced arg and --flag (exercises symlinked /usr/bin/python3).
    res_inline = backend.run_command(
        [
            "python3",
            "-c",
            "import sys; print(sys.argv[1:])",
            "a b",
            "--flag",
        ],
        workspace=ws_dir,
        role="evolver",
        outer_env=sourced_env,
        capture_output=True,
        timeout=20.0,
    )
    assert res_inline.returncode == 0, f"stderr={res_inline.stderr!r}"
    assert res_inline.stdout == "['a b', '--flag']\n"

    # 2. Workspace Python script file executes cleanly with narrow read_file grant.
    script = ws_dir / "optimize_kernel.py"
    script.write_text(
        "import sys\nprint('SCRIPT_ARGS', sys.argv[1:])\n",
        encoding="utf-8",
    )
    res_script = backend.run_command(
        ["python3", "optimize_kernel.py", "a b", "--flag"],
        workspace=ws_dir,
        role="evolver",
        outer_env=sourced_env,
        capture_output=True,
        timeout=20.0,
    )
    assert res_script.returncode == 0, f"stderr={res_script.stderr!r}"
    assert res_script.stdout == "SCRIPT_ARGS ['a b', '--flag']\n"

    # 3. Delegated sub-evolver uses sourced GRIMSEL_SUB_EVOLVER_KEY + Delegation Permit.
    deleg = admin_client.issue_delegation(
        origin="rsi-evolver",
        origin_group=WORKSPACE_ID,
        task_id="realbox-sub-task",
        to_agent="rsi-sub-evolver",
        to_group=WORKSPACE_ID,
        scopes=["fs:read:path=/workspace/target/**"],
        max_hops=1,
        max_fanout=2,
        max_total=4,
        ttl_secs=300,
        redelegate=False,
        cross_group_allowed=False,
    )
    res_sub = backend.run_command(
        ["python3", "-c", "import sys; print(sys.argv[1:])", "sub arg", "--ok"],
        workspace=ws_dir,
        role="sub-evolver",
        task_id="realbox-sub-task",
        delegation_permit=deleg["delegation_permit"],
        outer_env=sourced_env,
        capture_output=True,
        timeout=20.0,
    )
    assert res_sub.returncode == 0, f"stderr={res_sub.stderr!r}"
    assert res_sub.key_id is None
    assert res_sub.stdout == "['sub arg', '--ok']\n"


def test_wheel_packages_all_six_templates_and_runs_standalone(
    tmp_path: Path,
) -> None:
    """Build wheel into tmp_path, confirm all 6 templates are bundled, and run outside checkout."""
    setuptools_build_meta = pytest.importorskip("setuptools.build_meta")

    pkg_copy = tmp_path / "pkg"
    shutil.copytree(
        PLUGIN_ROOT,
        pkg_copy,
        ignore=shutil.ignore_patterns(
            "__pycache__", "*.pyc", ".pytest_cache", "build", "dist", "*.egg-info"
        ),
    )
    wheel_out = tmp_path / "dist"
    wheel_out.mkdir()

    old_cwd = os.getcwd()
    try:
        os.chdir(pkg_copy)
        wheel_name = setuptools_build_meta.build_wheel(str(wheel_out))
    finally:
        os.chdir(old_cwd)

    wheels = glob.glob(str(wheel_out / "*.whl"))
    assert len(wheels) == 1
    wheel_path = wheel_out / wheel_name
    assert wheel_path.is_file()

    expected_templates = {
        "grimsel_inferrsi/_templates/registry.toml",
        "grimsel_inferrsi/_templates/box.rsi.toml",
        "grimsel_inferrsi/_templates/policies/00-rsi-guardrails.dw",
        "grimsel_inferrsi/_templates/policies/10-role-evolver.dw",
        "grimsel_inferrsi/_templates/policies/11-role-evaluator.dw",
        "grimsel_inferrsi/_templates/policies/12-role-promoter.dw",
    }
    with zipfile.ZipFile(wheel_path, "r") as zf:
        names = set(zf.namelist())
        assert expected_templates.issubset(names), (
            f"missing templates in wheel: {expected_templates - names}"
        )
        installed_dir = tmp_path / "isolated-site"
        zf.extractall(installed_dir)

    isolated_ws = tmp_path / "isolated-ws"
    isolated_ws.mkdir()
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": str(tmp_path),
        "PYTHONPATH": str(installed_dir),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    # Explicitly ensure GRIMSEL_INFERRSI_TEMPLATE_DIR is absent.
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "grimsel_inferrsi.launcher",
            "--workspace",
            str(isolated_ws),
            "--dry-run-config",
            "--",
            "/usr/bin/echo",
            "hello",
        ],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr!r}"
    parsed = tomllib.loads(proc.stdout)
    assert parsed["agent"]["command"] == ["/usr/bin/echo", "hello"]
    assert not path_is_within(parsed["box_dir"], isolated_ws)

    # Confirm get_templates_dir + load_policy_templates resolve from isolated wheel site.
    probe = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "from grimsel_inferrsi.templates import get_templates_dir, load_policy_templates;"
                "d = get_templates_dir();"
                "p = [n for n, _ in load_policy_templates()];"
                "assert str(d).endswith('_templates'), d;"
                "assert len(p) == 4, p;"
                "print('WHEEL_TEMPLATES_OK')"
            ),
        ],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert probe.returncode == 0, f"stderr={probe.stderr!r}"
    assert "WHEEL_TEMPLATES_OK" in probe.stdout

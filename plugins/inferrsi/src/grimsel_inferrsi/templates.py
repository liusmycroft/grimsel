"""Template discovery, path validation, and injection-safe TOML rendering for InferRSI."""

from __future__ import annotations

import importlib.resources as importlib_resources
import os
from pathlib import Path
import re
import shutil
from typing import Mapping, Sequence

from .client import GrimselInputError, validate_pdp_url

BOX_TEMPLATE_PLACEHOLDERS: tuple[str, ...] = (
    "__BOX_NAME__",
    "__BOX_DIR__",
    "__PDP_URL__",
    "__AGENT_ID__",
    "__GROUP_ID__",
    "__WORKSPACE__",
    "__HOME_DIR__",
    "__TMP_DIR__",
    "__TARGET_DIR__",
    "__KNOWLEDGE_DIR__",
    "__CANDIDATES_DIR__",
)

RESERVED_MANAGED_ENV_KEYS: frozenset[str] = frozenset(
    {
        "HOME",
        "TMPDIR",
        "RSI_TARGET_DIR",
        "RSI_KNOWLEDGE_DIR",
        "RSI_CANDIDATES_DIR",
    }
)

_DEFAULT_AGENT_PATH = "/usr/local/bin:/usr/bin:/bin"
_SAFE_BOX_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_ENV_ASSIGN_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
_UNRESOLVED_PLACEHOLDER_RE = re.compile(r"__[A-Z0-9_]+__")
_FORBIDDEN_WORKSPACE_SCRIPT_ROOTS: frozenset[str] = frozenset(
    {"harness", "private", "delivery"}
)
_SHELL_INTERPRETERS: frozenset[str] = frozenset({"sh", "bash", "dash", "zsh"})
_EVAL_INTERPRETERS: frozenset[str] = frozenset({"node", "ruby", "perl"})


def _is_valid_templates_dir(candidate: Path) -> bool:
    return (candidate / "registry.toml").is_file() and (
        candidate / "box.rsi.toml"
    ).is_file()


def get_templates_dir(override: str | Path | None = None) -> Path:
    """Locate the canonical `templates/` directory for InferRSI policies and Box config."""
    candidates: list[Path] = []
    if override is not None:
        candidates.append(Path(override))
    env_dir = os.environ.get("GRIMSEL_INFERRSI_TEMPLATE_DIR", "").strip()
    if env_dir:
        candidates.append(Path(env_dir))
    pkg_file = Path(__file__).resolve()
    # Check wheel-bundled package resources before walking up to a source checkout.
    candidates.append(pkg_file.parent / "_templates")
    candidates.append(pkg_file.parents[2] / "templates")
    candidates.append(pkg_file.parent / "templates")

    for candidate in candidates:
        if _is_valid_templates_dir(candidate):
            return candidate

    try:
        res_root = importlib_resources.files("grimsel_inferrsi").joinpath("_templates")
        res_path = Path(os.fspath(res_root))  # type: ignore[arg-type]
        if _is_valid_templates_dir(res_path):
            return res_path
    except (TypeError, OSError, ModuleNotFoundError, AttributeError):
        pass

    raise FileNotFoundError(
        "Could not locate InferRSI templates directory containing registry.toml and box.rsi.toml"
    )


def load_registry_template(templates_dir: str | Path | None = None) -> str:
    """Read `templates/registry.toml`."""
    return (get_templates_dir(templates_dir) / "registry.toml").read_text(
        encoding="utf-8"
    )


def load_policy_templates(
    templates_dir: str | Path | None = None,
) -> list[tuple[str, str]]:
    """Read all `templates/policies/*.dw` files in deterministic sorted filename order."""
    policy_dir = get_templates_dir(templates_dir) / "policies"
    if not policy_dir.is_dir():
        raise FileNotFoundError(f"Policy directory not found: {policy_dir}")
    files = sorted(p for p in policy_dir.iterdir() if p.is_file() and p.suffix == ".dw")
    return [(p.name, p.read_text(encoding="utf-8")) for p in files]


def load_box_template(templates_dir: str | Path | None = None) -> str:
    """Read `templates/box.rsi.toml`."""
    return (get_templates_dir(templates_dir) / "box.rsi.toml").read_text(
        encoding="utf-8"
    )


def validate_no_path_traversal(raw_path: str, label: str = "path") -> str:
    """Reject empty paths, NUL/control bytes, and `..` path traversal components."""
    if not isinstance(raw_path, str):
        raise GrimselInputError(f"{label} must be a string")
    value = raw_path.strip()
    if not value:
        raise GrimselInputError(f"{label} must not be empty")
    if "\x00" in value or "\n" in value or "\r" in value:
        raise GrimselInputError(f"{label} contains forbidden control characters")
    if "\\" in value:
        raise GrimselInputError(f"{label} must use POSIX forward slashes")
    parts = value.split("/")
    if any(part == ".." for part in parts):
        raise GrimselInputError(
            f"{label} must not contain '..' traversal segments: {value!r}"
        )
    return value


def normalize_sandbox_path(raw_path: str, label: str = "path") -> str:
    """Validate and lexically normalize an absolute or `~/` sandbox path."""
    checked = validate_no_path_traversal(raw_path, label=label)
    if checked == "~":
        return "~"
    if checked.startswith("~/"):
        rest = "/".join(seg for seg in checked[2:].split("/") if seg and seg != ".")
        return f"~/{rest}" if rest else "~"
    if checked.startswith("/"):
        rest = "/".join(seg for seg in checked[1:].split("/") if seg and seg != ".")
        return f"/{rest}" if rest else "/"
    raise GrimselInputError(
        f"{label} must be an absolute path or start with '~/': {raw_path!r}"
    )


def path_is_within(child: str | Path, parent: str | Path) -> bool:
    """Return True when `child` resolves to `parent` or any path beneath `parent`."""
    child_real = Path(os.path.realpath(os.fspath(child)))
    parent_real = Path(os.path.realpath(os.fspath(parent)))
    return child_real == parent_real or parent_real in child_real.parents


def toml_escape_basic_string(value: str, *, allow_newlines: bool = False) -> str:
    """Escape a string for safe embedding inside a TOML basic string (`"..."`)."""
    if not isinstance(value, str):
        raise GrimselInputError("TOML string value must be str")
    out: list[str] = []
    for ch in value:
        code = ord(ch)
        if ch == "\x00":
            raise GrimselInputError("TOML value must not contain NUL bytes")
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\n":
            if not allow_newlines:
                raise GrimselInputError(
                    "TOML value must not contain newline characters"
                )
            out.append("\\n")
        elif ch == "\r":
            if not allow_newlines:
                raise GrimselInputError(
                    "TOML value must not contain carriage-return characters"
                )
            out.append("\\r")
        elif code < 0x20 or code == 0x7F:
            raise GrimselInputError(
                f"TOML value contains forbidden control char 0x{code:02x}"
            )
        else:
            out.append(ch)
    return "".join(out)


def toml_quote(value: str, *, allow_newlines: bool = False) -> str:
    """Return a TOML-quoted basic string literal."""
    return f'"{toml_escape_basic_string(value, allow_newlines=allow_newlines)}"'


def sanitize_box_name(raw: str) -> str:
    """Sanitize a Box instance name to `[A-Za-z0-9._-]` within strands-box's 32-byte limit."""
    cleaned = _SAFE_BOX_NAME_RE.sub("-", raw.strip()).strip(".-_")
    if not cleaned:
        cleaned = "rsi-box"
    return cleaned[:32]


def _validate_toml_path_value(value: str | Path, label: str) -> str:
    text = str(value).strip()
    validate_no_path_traversal(text, label=label)
    if text == "~" or text.startswith("~/"):
        text = os.path.expanduser(text)
    if not text.startswith("/"):
        raise GrimselInputError(
            f"{label} must be an absolute filesystem path: {text!r}"
        )
    return text


def _unescape_toml_basic_string(raw: str) -> str:
    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt == '"':
                out.append('"')
            elif nxt == "\\":
                out.append("\\")
            elif nxt == "t":
                out.append("\t")
            elif nxt == "n":
                out.append("\n")
            elif nxt == "r":
                out.append("\r")
            else:
                out.append(nxt)
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _find_toml_section_bounds(
    lines: list[str], section_header: str
) -> tuple[int, int] | None:
    start: int | None = None
    for idx, line in enumerate(lines):
        if line.strip() == section_header:
            start = idx
            break
    if start is None:
        return None
    end = len(lines)
    for idx in range(start + 1, len(lines)):
        stripped = lines[idx].strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            end = idx
            break
    return start, end


def _merge_agent_env_section(
    rendered: str, extra_env: Mapping[str, str] | None
) -> tuple[str, str]:
    """Merge `extra_env` into `[agent.env]` in place and return `(updated_toml, effective_path)`."""
    lines = rendered.splitlines()
    bounds = _find_toml_section_bounds(lines, "[agent.env]")
    if bounds is None:
        raise GrimselInputError("box.rsi.toml template missing [agent.env] section")
    sec_start, sec_end = bounds

    existing_key_lines: dict[str, int] = {}
    last_kv_idx = sec_start
    effective_path = _DEFAULT_AGENT_PATH

    for idx in range(sec_start + 1, sec_end):
        match = _ENV_ASSIGN_RE.match(lines[idx])
        if match:
            key = match.group(1)
            raw_rhs = match.group(2).strip()
            existing_key_lines[key] = idx
            last_kv_idx = idx
            if key == "PATH" and len(raw_rhs) >= 2 and raw_rhs[0] == '"' and raw_rhs[-1] == '"':
                effective_path = _unescape_toml_basic_string(raw_rhs[1:-1])

    if extra_env:
        appended: list[str] = []
        for raw_key, raw_val in sorted(extra_env.items()):
            key = str(raw_key)
            if not _ENV_KEY_RE.match(key):
                raise GrimselInputError(f"invalid environment variable name: {key!r}")
            if key in RESERVED_MANAGED_ENV_KEYS:
                raise GrimselInputError(
                    f"cannot override reserved managed [agent.env] key: {key!r}"
                )
            val_str = str(raw_val)
            entry = f"{key} = {toml_quote(val_str)}"
            if key == "PATH":
                effective_path = val_str
            if key in existing_key_lines:
                lines[existing_key_lines[key]] = entry
            else:
                appended.append(entry)

        if appended:
            insert_at = last_kv_idx + 1
            lines[insert_at:insert_at] = appended

    return "\n".join(lines) + "\n", effective_path


def _parse_toml_string_array_items(raw_inner: str) -> list[str]:
    items: list[str] = []
    i = 0
    n = len(raw_inner)
    while i < n:
        ch = raw_inner[i]
        if ch == "#":
            while i < n and raw_inner[i] != "\n":
                i += 1
            continue
        if ch == '"':
            i += 1
            buf: list[str] = []
            while i < n:
                cur = raw_inner[i]
                if cur == "\\" and i + 1 < n:
                    buf.append(cur)
                    buf.append(raw_inner[i + 1])
                    i += 2
                    continue
                if cur == '"':
                    i += 1
                    break
                buf.append(cur)
                i += 1
            items.append(_unescape_toml_basic_string("".join(buf)))
            continue
        i += 1
    return items


def _find_array_assignment_span(
    section_text: str, key: str
) -> tuple[int, int, list[str]] | None:
    pattern = re.compile(rf"(?m)^[ \t]*{re.escape(key)}[ \t]*=[ \t]*\[")
    match = pattern.search(section_text)
    if match is None:
        return None
    open_bracket = match.end() - 1
    i = open_bracket + 1
    n = len(section_text)
    in_string = False
    in_comment = False
    while i < n:
        ch = section_text[i]
        if in_comment:
            if ch == "\n":
                in_comment = False
            i += 1
            continue
        if in_string:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == "#":
            in_comment = True
            i += 1
            continue
        if ch == '"':
            in_string = True
            i += 1
            continue
        if ch == "]":
            items = _parse_toml_string_array_items(section_text[open_bracket + 1 : i])
            return match.start(), i + 1, items
        i += 1
    return None


def _format_toml_string_array(key: str, items: Sequence[str]) -> str:
    if not items:
        return f"{key} = []"
    body = "\n".join(f"  {toml_quote(item)}," for item in items)
    return f"{key} = [\n{body}\n]"


def _update_section_string_array(
    rendered: str,
    section_header: str,
    key: str,
    transform,
) -> str:
    lines = rendered.splitlines(keepends=True)
    bounds = _find_toml_section_bounds([ln.rstrip("\r\n") for ln in lines], section_header)
    if bounds is None:
        raise GrimselInputError(f"box.rsi.toml template missing {section_header} section")
    sec_start, sec_end = bounds
    prefix = "".join(lines[: sec_start + 1])
    section_body = "".join(lines[sec_start + 1 : sec_end])
    suffix = "".join(lines[sec_end:])

    span = _find_array_assignment_span(section_body, key)
    if span is not None:
        start_idx, end_idx, existing = span
        updated_items = list(transform(existing))
        replacement = _format_toml_string_array(key, updated_items)
        new_body = section_body[:start_idx] + replacement + section_body[end_idx:]
    else:
        updated_items = list(transform([]))
        replacement = _format_toml_string_array(key, updated_items)
        trimmed = section_body.rstrip("\n")
        if trimmed:
            new_body = trimmed + "\n" + replacement + "\n"
        else:
            new_body = replacement + "\n"
        if suffix and not new_body.endswith("\n\n"):
            new_body += "\n"

    return prefix + new_body + suffix


def _resolve_canonical_exec_entry(candidate: str) -> str | None:
    """Resolve `candidate` to an existing, canonical, non-symlink executable path, or None."""
    raw = candidate.strip()
    if not raw or "\x00" in raw:
        return None
    try:
        real = os.path.realpath(raw)
    except OSError:
        return None
    p = Path(real)
    if not p.is_absolute():
        return None
    try:
        if p.is_symlink() or not p.is_file():
            return None
        if os.path.realpath(real) != real:
            return None
        if not os.access(real, os.X_OK):
            return None
    except OSError:
        return None
    return real


def _extract_shebang_interpreters(exec_path: str, search_path: str) -> list[str]:
    """Return canonical executable paths referenced by a script shebang line, if any."""
    try:
        with open(exec_path, "rb") as stream:
            head = stream.read(512)
    except OSError:
        return []
    if not head.startswith(b"#!"):
        return []
    first_line = head[2:].splitlines()[0].decode("utf-8", errors="ignore").strip()
    if not first_line:
        return []
    tokens = first_line.split()
    if not tokens:
        return []

    resolved: list[str] = []
    interp = _resolve_canonical_exec_entry(tokens[0])
    if interp:
        resolved.append(interp)
        if Path(interp).name == "env":
            for tok in tokens[1:]:
                if tok.startswith("-"):
                    continue
                target = shutil.which(tok, path=search_path) or shutil.which(tok)
                if target:
                    real_target = _resolve_canonical_exec_entry(target)
                    if real_target and real_target not in resolved:
                        resolved.append(real_target)
                break
    return resolved


def resolve_command_exec_paths(
    command: Sequence[str],
    *,
    search_path: str = _DEFAULT_AGENT_PATH,
    existing_entries: Sequence[str] = (),
) -> list[str]:
    """Resolve canonical non-symlink `[agent.filesystem].exec` paths for `command`."""
    out: list[str] = []
    seen: set[str] = set()

    def add_unique(path_str: str) -> None:
        if path_str not in seen:
            seen.add(path_str)
            out.append(path_str)

    # Retain static entries only when they already name an existing canonical non-symlink binary.
    for entry in existing_entries:
        canonical = _resolve_canonical_exec_entry(entry)
        if canonical is not None and canonical == entry:
            add_unique(canonical)

    if command:
        prog = str(command[0]).strip()
        found: str | None = None
        if prog:
            if os.path.isabs(prog):
                found = prog
            elif "/" not in prog:
                found = shutil.which(prog, path=search_path) or shutil.which(prog)
        if found:
            real_prog = _resolve_canonical_exec_entry(found)
            if real_prog is not None:
                add_unique(real_prog)
                for interp in _extract_shebang_interpreters(real_prog, search_path):
                    add_unique(interp)

    return out


def _extract_script_operand(command: Sequence[str]) -> str | None:
    if len(command) < 2:
        return None
    prog_name = Path(str(command[0])).name.lower()
    args = [str(part) for part in command[1:]]

    if prog_name == "python" or prog_name.startswith("python3"):
        i = 0
        while i < len(args):
            tok = args[i]
            if tok in ("-c", "-m", "-"):
                return None
            if tok == "--":
                return args[i + 1] if i + 1 < len(args) else None
            if tok in ("-W", "-X", "--check-hash-based-pycs"):
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            return tok
        return None

    if prog_name in _SHELL_INTERPRETERS:
        i = 0
        while i < len(args):
            tok = args[i]
            if tok in ("-c", "-s"):
                return None
            if tok == "--":
                return args[i + 1] if i + 1 < len(args) else None
            if tok in ("-o", "+o"):
                i += 2
                continue
            if tok.startswith("-") or tok.startswith("+"):
                i += 1
                continue
            return tok
        return None

    if prog_name in _EVAL_INTERPRETERS:
        i = 0
        while i < len(args):
            tok = args[i]
            if tok in ("-e", "-p", "--eval", "--print"):
                return None
            if tok == "--":
                return args[i + 1] if i + 1 < len(args) else None
            if tok.startswith("-"):
                i += 1
                continue
            return tok
        return None

    return None


def _resolve_workspace_script_read_file(
    command: Sequence[str],
    *,
    workspace: str,
    box_dir: str,
) -> str | None:
    """Return canonical path to a safe regular workspace script if `command` runs one."""
    script_arg = _extract_script_operand(command)
    if not script_arg:
        return None
    if "\x00" in script_arg or "\n" in script_arg or "\r" in script_arg or "\\" in script_arg:
        return None
    if any(part == ".." for part in script_arg.split("/")):
        return None

    ws_path = Path(workspace)
    if not ws_path.is_dir():
        return None
    ws_real = Path(os.path.realpath(ws_path))

    raw_path = Path(script_arg)
    if raw_path.is_absolute():
        rel: Path | None = None
        for base in (ws_path, ws_real):
            try:
                rel = raw_path.relative_to(base)
                break
            except ValueError:
                continue
        if rel is None or not rel.parts:
            return None
    else:
        rel = raw_path
        if not rel.parts:
            return None

    # Never expose frozen harness, private secrets, delivery artifacts, or dotenv files.
    if rel.parts[0] in _FORBIDDEN_WORKSPACE_SCRIPT_ROOTS:
        return None

    cursor = ws_real
    for part in rel.parts:
        cursor = cursor / part
        if cursor.is_symlink():
            return None

    if not cursor.is_file() or cursor.is_symlink():
        return None
    if cursor.name == ".env" or cursor.name.startswith(".env."):
        return None

    script_real = Path(os.path.realpath(cursor))
    if script_real != cursor:
        return None
    if ws_real not in script_real.parents:
        return None
    if path_is_within(script_real, box_dir):
        return None
    return str(script_real)


def render_box_toml(
    *,
    agent_id: str,
    workspace: str | Path,
    pdp_url: str,
    box_dir: str | Path,
    target_dir: str | Path,
    knowledge_dir: str | Path,
    candidates_dir: str | Path | None = None,
    group_id: str = "default",
    box_name: str | None = None,
    home_dir: str | Path | None = None,
    tmp_dir: str | Path | None = None,
    command: Sequence[str] | None = None,
    extra_env: Mapping[str, str] | None = None,
    inject_openai: bool = False,
    inject_anthropic: bool = False,
    templates_dir: str | Path | None = None,
) -> str:
    """Render `templates/box.rsi.toml` safely with TOML escaping and optional egress blocks."""
    clean_agent = agent_id.strip()
    if not clean_agent:
        raise GrimselInputError("agent_id must be non-empty")
    clean_group = group_id.strip() or "default"
    clean_url = validate_pdp_url(pdp_url)

    ws_str = _validate_toml_path_value(workspace, "workspace")
    box_dir_str = _validate_toml_path_value(box_dir, "box_dir")
    if path_is_within(box_dir_str, ws_str):
        raise GrimselInputError(
            f"box_dir {box_dir_str!r} must be strictly outside workspace {ws_str!r}"
        )
    target_str = _validate_toml_path_value(target_dir, "target_dir")
    knowledge_str = _validate_toml_path_value(knowledge_dir, "knowledge_dir")
    candidates_str = _validate_toml_path_value(
        candidates_dir if candidates_dir is not None else Path(ws_str) / "candidates",
        "candidates_dir",
    )
    home_str = _validate_toml_path_value(
        home_dir if home_dir is not None else Path(box_dir_str).parent / "home",
        "home_dir",
    )
    tmp_str = _validate_toml_path_value(
        tmp_dir if tmp_dir is not None else Path(box_dir_str).parent / "tmp",
        "tmp_dir",
    )
    safe_name = sanitize_box_name(box_name or clean_agent)

    replacements: dict[str, str] = {
        "__BOX_NAME__": toml_escape_basic_string(safe_name),
        "__BOX_DIR__": toml_escape_basic_string(box_dir_str),
        "__PDP_URL__": toml_escape_basic_string(clean_url),
        "__AGENT_ID__": toml_escape_basic_string(clean_agent),
        "__GROUP_ID__": toml_escape_basic_string(clean_group),
        "__WORKSPACE__": toml_escape_basic_string(ws_str),
        "__HOME_DIR__": toml_escape_basic_string(home_str),
        "__TMP_DIR__": toml_escape_basic_string(tmp_str),
        "__TARGET_DIR__": toml_escape_basic_string(target_str),
        "__KNOWLEDGE_DIR__": toml_escape_basic_string(knowledge_str),
        "__CANDIDATES_DIR__": toml_escape_basic_string(candidates_str),
    }

    rendered = load_box_template(templates_dir)
    for token, escaped_val in replacements.items():
        rendered = rendered.replace(token, escaped_val)

    effective_cmd: list[str]
    if command is not None:
        effective_cmd = [str(part) for part in command]
        if not effective_cmd or not effective_cmd[0].strip():
            raise GrimselInputError(
                "command must contain at least one non-empty executable"
            )
        rendered_cmd = ", ".join(toml_quote(arg) for arg in effective_cmd)
        rendered = rendered.replace(
            'command = ["bash"]', f"command = [{rendered_cmd}]", 1
        )
    else:
        effective_cmd = ["bash"]

    rendered, effective_path = _merge_agent_env_section(rendered, extra_env)

    rendered = _update_section_string_array(
        rendered,
        "[agent.filesystem]",
        "exec",
        lambda existing: resolve_command_exec_paths(
            effective_cmd,
            search_path=effective_path,
            existing_entries=existing,
        ),
    )

    script_read_file = _resolve_workspace_script_read_file(
        effective_cmd,
        workspace=ws_str,
        box_dir=box_dir_str,
    )
    if script_read_file is not None:
        rendered = _update_section_string_array(
            rendered,
            "[agent.filesystem]",
            "read_file",
            lambda existing: (
                existing
                if script_read_file in existing
                else [*existing, script_read_file]
            ),
        )

    if inject_anthropic:
        rendered = (
            rendered.rstrip()
            + "\n\n[egress.anthropic]\n"
            + 'destinations = ["api.anthropic.com"]\n'
            + 'secret.ref = "env://ANTHROPIC_API_KEY"\n'
            + 'secret.header = "x-api-key"\n'
            + 'secret.phantom_prefix = "sk-ant-"\n'
        )

    if inject_openai:
        rendered = (
            rendered.rstrip()
            + "\n\n[egress.openai]\n"
            + 'destinations = ["api.openai.com"]\n'
            + 'secret.ref = "env://OPENAI_API_KEY"\n'
            + 'secret.phantom_prefix = "sk-"\n'
        )

    leftover = _UNRESOLVED_PLACEHOLDER_RE.findall(rendered)
    if leftover:
        raise GrimselInputError(
            f"Unresolved template placeholders in rendered box.toml: {sorted(set(leftover))}"
        )

    return rendered.rstrip() + "\n"

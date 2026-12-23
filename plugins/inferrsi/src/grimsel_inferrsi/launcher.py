"""CLI launcher (`grimsel-inferrsi-run`) for running InferRSI coding agents under Grimsel Box."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
from typing import Sequence

from .backend import ALLOWED_SESSION_ROLES, GrimselBoxBackend, plan_runtime_layout
from .client import GrimselError, GrimselPolicyError
from .hook import EXIT_INPUT_ERROR, EXIT_OK, EXIT_POLICY_DENIED


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="grimsel-inferrsi-run",
        description="Launch an InferRSI evolver or sub-evolver session inside Grimsel Box.",
    )
    parser.add_argument(
        "--role",
        choices=sorted(ALLOWED_SESSION_ROLES),
        default="evolver",
        help="Grimsel role for this session (default: evolver).",
    )
    parser.add_argument(
        "--agent-id",
        default=None,
        help="Explicit Box::Agent principal ID (defaults to rsi-evolver or rsi-sub-evolver).",
    )
    parser.add_argument(
        "--group-id",
        "--workspace-id",
        dest="group_id",
        default=None,
        help="Grimsel policy workspace/group ID (falls back to GRIMSEL_WORKSPACE_ID, GRIMSEL_GROUP_ID, then 'default').",
    )
    parser.add_argument(
        "--workspace",
        required=True,
        help="Host workspace root directory for the optimization session.",
    )
    parser.add_argument(
        "--task-id",
        default=None,
        help="Task identifier scoping taint and delegation state.",
    )
    parser.add_argument(
        "--target-dir",
        default=None,
        help="Target repository directory (falls back to GRIMSEL_RSI_TARGET_DIR, then <workspace>/target).",
    )
    parser.add_argument(
        "--knowledge-dir",
        default=None,
        help="Read-only knowledge directory (falls back to GRIMSEL_RSI_KNOWLEDGE_DIR, then <workspace>/knowledge).",
    )
    parser.add_argument(
        "--candidates-dir",
        default=None,
        help="Candidate staging directory (falls back to GRIMSEL_RSI_CANDIDATES_DIR, then <workspace>/candidates).",
    )
    parser.add_argument(
        "--pdp-url",
        default=None,
        help="Grimsel dbox-server HTTP(S) URL (falls back to GRIMSEL_URL, GRIMSEL_PDP_URL, then http://127.0.0.1:8080).",
    )
    parser.add_argument(
        "--delegation-permit",
        default=None,
        help="Delegation Permit token (required for --role sub-evolver).",
    )
    parser.add_argument(
        "--box-bin",
        default=None,
        help="Path or executable name for strands-box (falls back to GRIMSEL_BOX_BIN).",
    )
    parser.add_argument(
        "--ttl-secs",
        type=int,
        default=3600,
        help="Lifetime in seconds for auto-issued ephemeral Agent Keys (default: 3600).",
    )
    parser.add_argument(
        "--dry-run-config",
        action="store_true",
        help="Print the rendered box.toml to stdout without invoking strands-box.",
    )
    parser.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="Command to execute inside Grimsel Box (pass after `--`).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for `grimsel-inferrsi-run`."""
    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_INPUT_ERROR

    cmd = list(args.command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        sys.stderr.write("grimsel-inferrsi-run: missing command after `--`\n")
        return EXIT_INPUT_ERROR

    backend = GrimselBoxBackend(pdp_url=args.pdp_url, box_bin=args.box_bin)

    try:
        if args.dry_run_config:
            ws = Path(args.workspace).resolve()
            agent_id = args.agent_id or (
                "rsi-sub-evolver" if args.role == "sub-evolver" else "rsi-evolver"
            )
            layout = plan_runtime_layout(ws, agent_id=agent_id, create=False)
            toml_text = backend.render_box_config(
                agent_id=agent_id,
                workspace=ws,
                pdp_url=args.pdp_url,
                box_dir=layout.box_dir,
                home_dir=layout.home_dir,
                tmp_dir=layout.tmp_dir,
                target_dir=args.target_dir,
                knowledge_dir=args.knowledge_dir,
                candidates_dir=args.candidates_dir,
                group_id=args.group_id,
                command=cmd,
            )
            sys.stdout.write(toml_text)
            return EXIT_OK

        result = backend.run_command(
            cmd,
            workspace=args.workspace,
            role=args.role,
            agent_id=args.agent_id,
            group_id=args.group_id,
            task_id=args.task_id,
            target_dir=args.target_dir,
            knowledge_dir=args.knowledge_dir,
            candidates_dir=args.candidates_dir,
            pdp_url=args.pdp_url,
            delegation_permit=args.delegation_permit,
            box_bin=args.box_bin,
            ttl_secs=args.ttl_secs,
        )
        return result.returncode
    except GrimselPolicyError as exc:
        sys.stderr.write(f"grimsel-inferrsi-run: policy error: {exc}\n")
        return EXIT_POLICY_DENIED
    except GrimselError as exc:
        sys.stderr.write(f"grimsel-inferrsi-run: error: {exc}\n")
        return EXIT_INPUT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())

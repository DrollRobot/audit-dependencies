"""The audit-dependencies command line: read the arguments, run the audit, print the report.

``--help`` gives usage only. docs/usage.md documents what the command checks, what --fix
changes, and the exit status.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from contextlib import AbstractContextManager, nullcontext
from pathlib import Path

from audit_dependencies.json_report import render_json
from audit_dependencies.report import (
    EXIT_ERROR,
    exit_code,
)
from audit_dependencies.runner import NoProgress, Progress, run_audit
from audit_dependencies.style import Output
from audit_dependencies.text_report import print_text
from audit_dependencies.transport import HttpsTransport
from audit_dependencies.uv import find_uv

EXIT_CANCELLED = 130
DESCRIPTION = (
    "Check a uv project's dependencies for versions with known vulnerabilities. "
    "With --fix, raise version floors past them."
)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse the command line.

    The project folder can be given as the ``PATH`` positional argument or as ``--path``.
    Giving both is a usage error, which exits with status 2.

    Args:
        argv: The arguments, without the program name. ``None`` reads ``sys.argv``.

    Returns:
        The parsed arguments. ``path`` is ``PATH``, ``--path``, or the current folder.
    """
    parser = argparse.ArgumentParser(prog="audit-dependencies", description=DESCRIPTION)
    parser.add_argument(
        "positional_path",
        nargs="?",
        type=Path,
        default=None,
        metavar="PATH",
        help="A folder inside the project (default: the current folder).",
    )
    parser.add_argument("--path", type=Path, default=None, metavar="DIR", help="Same as PATH.")
    parser.add_argument(
        "--fix",
        action="store_true",
        help="Refresh uv.lock and add, raise or remove floors in pyproject.toml. Without it, "
        "no file changes.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Report format (default: text).",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Also show vulnerability details and everything that needs no action.",
    )
    args = parser.parse_args(argv)
    if args.positional_path is not None and args.path is not None:
        parser.error("give the project folder as PATH or --path, not both")
    args.path = args.positional_path or args.path or Path.cwd()
    return args


def main(argv: Sequence[str] | None = None) -> int:
    """Run the audit and print the report.

    The text format shows a progress bar on stderr, so stdout holds only the report.

    Args:
        argv: The arguments, without the program name. ``None`` reads ``sys.argv``.

    Returns:
        The exit status.
    """
    args = parse_args(argv)
    start = args.path.expanduser()
    if not start.is_dir():
        print(f"ERROR: Not a folder: {start}", file=sys.stderr)
        return EXIT_ERROR
    showing: AbstractContextManager[Progress] = nullcontext(NoProgress())
    if args.format == "text":
        showing = Output(sys.stderr).progress()
    transport = HttpsTransport()
    try:
        with showing as progress:
            report = run_audit(
                start.resolve(),
                fix=args.fix,
                transport=transport,
                uv_factory=find_uv,
                progress=progress,
            )
    except KeyboardInterrupt:
        print("Cancelled.", file=sys.stderr)
        return EXIT_CANCELLED
    finally:
        transport.close()
    if args.format == "json":
        print(render_json(report, verbose=args.verbose))
    else:
        print_text(report, Output(sys.stdout), verbose=args.verbose)
    return exit_code(report)

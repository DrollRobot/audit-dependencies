"""Run uv in the project folder.

The audit runs three uv commands, all in the project folder:

    uv lock --check     Read-only mode. Fails when uv.lock is missing or out of date.
    uv lock --upgrade   ``--fix`` only. Moves every package to the newest allowed version.
    uv lock             ``--fix`` only. Runs after each edit to pyproject.toml.

``uv lock`` can run build code from dependencies, so use the command only in repositories you
trust.
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from audit_dependencies.errors import AuditError


@dataclass(frozen=True)
class UvResult:
    """The outcome of one uv command.

    Attributes:
        ok: uv exited with status 0.
        output: uv's stdout and stderr together, stripped.
    """

    ok: bool
    output: str


class UvRunner(Protocol):
    """Runs uv commands in the project folder."""

    def run(self, *args: str) -> UvResult:
        """Run ``uv <args>`` and return the outcome.

        Args:
            args: The arguments after ``uv``.

        Returns:
            The outcome.
        """
        ...


class Uv:
    """Runs the uv executable in one folder."""

    def __init__(self, executable: str, folder: Path) -> None:
        """Remember the executable and the folder.

        Args:
            executable: Path to the uv executable.
            folder: The folder to run uv in.
        """
        self.executable = executable
        self.folder = folder

    def run(self, *args: str) -> UvResult:
        """Run ``uv <args> --color never --no-progress`` in the folder.

        Args:
            args: The arguments after ``uv``.

        Returns:
            The outcome.
        """
        result = subprocess.run(  # noqa: S603  (fixed argv list, no shell)
            [self.executable, *args, "--color", "never", "--no-progress"],
            cwd=self.folder,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        return UvResult(result.returncode == 0, (result.stdout or "").strip())


def find_uv(folder: Path) -> Uv:
    """Return a runner for the uv found on PATH.

    Args:
        folder: The folder to run uv in.

    Returns:
        The runner.

    Raises:
        AuditError: uv is not on PATH.
    """
    executable = shutil.which("uv")
    if executable is None:
        raise AuditError(
            "uv was not found on PATH.",
            next_step="Install uv (https://docs.astral.sh/uv/), then run this command again.",
        )
    return Uv(executable, folder)

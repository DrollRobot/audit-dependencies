"""The errors that stop the audit. Each one makes the command exit with status 2.

Each error carries a next step: what the person running the command should do about it. The
report prints it under "Next steps". Each class has a default next step. The code that raises an
error gives a more specific one when it knows more.
"""

from __future__ import annotations

REPORT_BUG = (
    "Run this command again. If the same error comes back, report it as a bug in "
    "audit-dependencies."
)


class AuditError(Exception):
    """The audit cannot give a complete answer, so it must not report a clean result.

    Attributes:
        next_step: What to do about the error.
    """

    next_step = "Fix the problem described above, then run this command again."

    def __init__(self, message: str, *, next_step: str | None = None) -> None:
        """Record the message and, when given, a next step that replaces the class default.

        Args:
            message: What failed.
            next_step: What to do about it, or ``None`` for the class default.
        """
        super().__init__(message)
        if next_step is not None:
            self.next_step = next_step


class ProjectError(AuditError):
    """pyproject.toml or uv.lock is missing, unreadable, or not in the expected form."""

    next_step = "Fix the file named above, then run this command again."


class FetchError(AuditError):
    """A request to PyPI or OSV failed, or its response is not in the expected form.

    The default next step is for a response in an unexpected form. Network failures give their
    own next step.
    """

    next_step = REPORT_BUG

    def __init__(
        self, message: str, status: int | None = None, *, next_step: str | None = None
    ) -> None:
        """Record the message, the HTTP status, and the next step.

        Args:
            message: What failed, including the URL.
            status: The HTTP status code, or ``None`` when no response arrived.
            next_step: What to do about it, or ``None`` for the class default.
        """
        super().__init__(message, next_step=next_step)
        self.status = status


class EditError(AuditError):
    """An edit to pyproject.toml could not be made, or changed more than it should.

    Every edit is checked before pyproject.toml is written, so the step that raises this error
    has not changed the file.
    """

    next_step = REPORT_BUG

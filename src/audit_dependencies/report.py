"""Hold the audit's results, and pick the exit code and the next steps.

Exit codes:

    0  No allowed version of a direct dependency is vulnerable, and no transitive dependency
       needs a security floor it does not have. With --fix, this is the state after the
       fixes.
    1  Findings remain.
    2  Error. The audit could not finish, so it does not report a result.

text_report.py prints the report for people, and json_report.py prints it as JSON. The next steps
are for the JSON, and name its fields. Errors carry their own next step. This guidance belongs in
the report, so the docs and the procedures that run this command do not repeat it.

Both reports use clean() on text from advisories and from uv. It removes control characters and
replaces non-ASCII characters, so the text cannot change the terminal.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from audit_dependencies.checks import LineAudit
from audit_dependencies.errors import AuditError
from audit_dependencies.osv import Advisory
from audit_dependencies.project import LockedPackage, Skipped
from audit_dependencies.pypi import Release

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

FIXED = "fixed"
SUGGESTED = "suggested"
DECISION = "decision"

FLOOR_KEPT = "kept"
FLOOR_REMOVABLE = "removable"
FLOOR_REMOVED = "removed"

SUMMARY_LIMIT = 200
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")

STEP_APPLY = (
    'Run this command with --fix to apply the findings with status "suggested" and remove the '
    'security floors with status "removable".'
)
STEP_DECIDE = (
    'Decide what to do about each finding with status "decision". Its note says why it was not '
    "fixed."
)
STEP_HELD_BACK = (
    'Decide whether to raise the upper bound of each line in "held_back". This command never '
    "raises them."
)
STEP_REVIEW = 'Review the edits in "changes" and the new uv.lock.'
STEP_TEST = "Install the updated uv.lock and run the project's tests."
STEP_KEPT = (
    "Changes made before the error were kept. Review pyproject.toml and uv.lock before "
    "committing them."
)


@dataclass(frozen=True)
class Change:
    """One change made to pyproject.toml.

    Attributes:
        where: The TOML keys of the array or table, joined with dots.
        old: The string or entry before the change, or ``None`` for an addition.
        new: The string or entry after the change, or ``None`` for a deletion.
    """

    where: str
    old: str | None
    new: str | None


@dataclass(frozen=True)
class DirectFinding:
    """A direct dependency line that allows a vulnerable version.

    Attributes:
        audit: The line's check result.
        status: ``fixed``, ``suggested`` (report-only mode), or ``decision`` (no fix found).
        new_text: The rewritten line, when there is one.
        note: Why a decision is needed.
    """

    audit: LineAudit
    status: str
    new_text: str | None
    note: str = ""


@dataclass(frozen=True)
class TransitiveFinding:
    """A transitive package that needs a security floor, or whose locked version has advisories.

    Attributes:
        package: The locked package.
        advisories: The advisory IDs, sorted.
        floor: The release the security floor line starts at, when there is one.
        status: ``fixed``, ``suggested`` (report-only mode), or ``decision`` (no fix found).
        new_text: The security floor line to add, or that was added.
        note: Why a decision is needed.
        targets: The dependency lists the floor line goes in, as dotted TOML keys.
        reason: Why the package needs a floor, in one sentence without a final period, or
            ``""`` for a locked version found vulnerable after re-locking.
    """

    package: LockedPackage
    advisories: tuple[str, ...]
    floor: Release | None
    status: str
    new_text: str | None = None
    note: str = ""
    targets: tuple[str, ...] = ()
    reason: str = ""


@dataclass(frozen=True)
class FloorFinding:
    """A recorded security floor, and whether it is still needed.

    Attributes:
        name: The floored package, normalized.
        lines: Each floor line's text and dotted location. Empty when the record has no line.
        status: ``kept``, ``removable`` (report-only mode) or ``removed``.
        reason: Why, in one sentence without a final period.
    """

    name: str
    lines: tuple[tuple[str, str], ...]
    status: str
    reason: str


@dataclass
class Report:
    """Everything the audit found and did.

    Attributes:
        fix: The run was allowed to change files.
        root: The project folder, once found.
        commands: The uv commands that changed uv.lock, in the order they ran.
        changes: Changes made to pyproject.toml.
        lines_checked: The number of direct dependency lines checked.
        versions_checked: The number of direct dependency versions sent to OSV.
        direct: Direct lines that allow, or allowed, a vulnerable version.
        transitive_checked: The number of transitive packages checked.
        transitive: Transitive packages that need, or needed, a security floor.
        floors: Every recorded security floor, and whether it is still needed.
        held_back: Direct lines whose newest release is above the allowed range.
        skipped: Lines and packages that are not checked.
        unparsable: For each package, the number of PyPI versions that cannot be parsed.
        advisories: The details of every advisory found.
        error: Why the audit stopped, or ``None``.
        error_next_step: What to do about the error, or ``None``.
        files_changed: pyproject.toml or uv.lock is different from before the run.
    """

    fix: bool
    root: Path | None = None
    commands: list[str] = field(default_factory=list)
    changes: list[Change] = field(default_factory=list)
    lines_checked: int = 0
    versions_checked: int = 0
    direct: list[DirectFinding] = field(default_factory=list)
    transitive_checked: int = 0
    transitive: list[TransitiveFinding] = field(default_factory=list)
    floors: list[FloorFinding] = field(default_factory=list)
    held_back: list[LineAudit] = field(default_factory=list)
    skipped: list[Skipped] = field(default_factory=list)
    unparsable: dict[str, int] = field(default_factory=dict)
    advisories: dict[str, Advisory] = field(default_factory=dict)
    error: str | None = None
    error_next_step: str | None = None
    files_changed: bool = False

    @property
    def open_direct(self) -> list[DirectFinding]:
        """Return the direct findings that are not fixed."""
        return [finding for finding in self.direct if finding.status != FIXED]

    @property
    def open_transitive(self) -> list[TransitiveFinding]:
        """Return the transitive findings that are not fixed."""
        return [finding for finding in self.transitive if finding.status != FIXED]


def exit_code(report: Report) -> int:
    """Pick the exit code for a report.

    Args:
        report: The report.

    Returns:
        2 for an error, 1 when findings remain, else 0.
    """
    if report.error is not None:
        return EXIT_ERROR
    if report.open_direct or report.open_transitive:
        return EXIT_FINDINGS
    return EXIT_CLEAN


def next_steps(report: Report) -> list[str]:
    """List what the person running the command should do, in order.

    After an error, the findings are incomplete, so only the error's next step is listed, and
    a reminder about changes kept from the steps before the error.

    Args:
        report: The report.

    Returns:
        The steps. An empty list means nothing is left to do.
    """
    if report.error is not None:
        steps = [report.error_next_step or AuditError.next_step]
        if report.files_changed:
            steps.append(STEP_KEPT)
        return steps
    statuses = {f.status for f in report.direct} | {f.status for f in report.transitive}
    steps = []
    if SUGGESTED in statuses or any(f.status == FLOOR_REMOVABLE for f in report.floors):
        steps.append(STEP_APPLY)
    if DECISION in statuses:
        steps.append(STEP_DECIDE)
    if report.held_back:
        steps.append(STEP_HELD_BACK)
    if report.files_changed:
        steps += [STEP_REVIEW, STEP_TEST]
    return steps


def clean(text: str, limit: int | None = SUMMARY_LIMIT) -> str:
    """Make outside text safe to print on one line.

    Removes control characters, replaces non-ASCII characters with ``?``, joins whitespace,
    and shortens the text to *limit* characters.

    Args:
        text: Text from an advisory or another outside source.
        limit: The longest result, or ``None`` for no limit.

    Returns:
        The safe text.
    """
    text = _CONTROL.sub(" ", text).encode("ascii", "replace").decode("ascii")
    text = " ".join(text.split())
    if limit is not None and len(text) > limit:
        text = text[: limit - 3] + "..."
    return text


def clean_block(text: str) -> str:
    """Make outside text with several lines safe to print, keeping the line breaks.

    Args:
        text: Text such as uv's output.

    Returns:
        The safe text, one cleaned line per input line.
    """
    return "\n".join(clean(line, limit=None) for line in text.splitlines())

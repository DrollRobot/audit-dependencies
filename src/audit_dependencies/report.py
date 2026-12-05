"""Hold the audit's results, print them as text or JSON, and pick the exit code.

Exit codes:

    0  No allowed version of a direct dependency is vulnerable, and no transitive dependency
       needs a security floor it does not have. With --fix, this is the state after the
       fixes.
    1  Findings remain.
    2  Error. The audit could not finish, so it does not report a result.

Both formats end with "Next steps": what the person running the command should do, in order.
Errors carry their own next step. This guidance belongs in the report, so the docs and the
procedures that run this command do not repeat it.

Text from advisories and from uv has control characters removed and non-ASCII characters
replaced before it is printed, so it cannot change the terminal.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from packaging.utils import NormalizedName

from audit_dependencies.checks import LineAudit, distinct_advisories
from audit_dependencies.errors import AuditError
from audit_dependencies.osv import Advisory
from audit_dependencies.project import FLOORS, LockedPackage, Skipped, dotted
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
_FLOOR_LABELS = {
    FLOOR_KEPT: "still needed",
    FLOOR_REMOVABLE: "no longer needed, and --fix removes it",
    FLOOR_REMOVED: "removed",
}

SUMMARY_LIMIT = 200
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")

STEP_APPLY = "Run this command with --fix to apply the suggested changes."
STEP_DECIDE = (
    'Decide what to do about each item marked "Needs a decision". Its note says why it was not '
    "fixed."
)
STEP_HELD_BACK = (
    'Decide whether to raise each upper bound listed under "Held back by upper bounds". '
    "This command never raises them."
)
STEP_REVIEW = "Review the changes listed above."
STEP_TEST = "Install the updated uv.lock and run the project's tests."
STEP_KEPT = (
    "The changes listed above were made before the error, and were kept. Review them before "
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


def result_line(report: Report) -> str:
    """Return the report's last line, which starts with ``RESULT:``.

    Args:
        report: The report.

    Returns:
        The line.
    """
    if report.error is not None:
        return "RESULT: ERROR - the audit did not finish, so there is no result"
    direct, transitive = len(report.open_direct), len(report.open_transitive)
    if not direct and not transitive:
        return "RESULT: CLEAN"
    parts = []
    if direct:
        parts.append(f"{direct} direct dependency line{'s' if direct != 1 else ''}")
    if transitive:
        parts.append(f"{transitive} transitive package{'s' if transitive != 1 else ''}")
    verb = "allows" if direct + transitive == 1 else "allow"
    return f"RESULT: FINDINGS - {' and '.join(parts)} still {verb} known-vulnerable versions"


def render_text(report: Report) -> str:
    """Render the report as text.

    Args:
        report: The report.

    Returns:
        The text, ending with the ``RESULT:`` line.
    """
    out: list[str] = [f"audit-dependencies: {report.root or '(no project found)'}"]
    out.append("Mode: fix" if report.fix else "Mode: report only (run with --fix to make changes)")

    if report.commands:
        out += ["", "Commands run that changed uv.lock:"]
        out += [f"  {command}" for command in report.commands]

    if report.changes:
        out += ["", "Changes to pyproject.toml:"]
        for change in report.changes:
            if change.new is None:
                out.append(f'  {change.where}: removed "{change.old}"')
            elif change.old is None:
                out.append(f'  {change.where}: added "{change.new}"')
            else:
                out.append(f'  {change.where}: "{change.old}" -> "{change.new}"')

    if report.floors:
        out += ["", f"Security floors (recorded in [{dotted(FLOORS)}]):"]
        out += [_floor_line(finding) for finding in report.floors]

    if report.lines_checked:
        out += [
            "",
            f"Direct dependencies: {report.lines_checked} lines, "
            f"{report.versions_checked} versions checked.",
        ]
        if not report.direct:
            out.append("  No allowed version has a known advisory.")
        for finding in report.direct:
            out += _direct_lines(finding, report.advisories)

    if report.transitive_checked:
        out += [
            "",
            f"Transitive dependencies: {report.transitive_checked} packages checked.",
        ]
        if not report.transitive:
            out.append("  None can be installed at a version with a known advisory.")
        for item in report.transitive:
            out += _transitive_lines(item, report.advisories)

    if report.held_back:
        out += ["", "Held back by upper bounds (needs a decision; this command never raises them):"]
        for audit in report.held_back:
            allowed = audit.newest_allowed.text if audit.newest_allowed else "none"
            newest = audit.newest.text if audit.newest else "none"
            out.append(
                f"  {audit.line.text} ({audit.line.where}): newest release {newest}, "
                f"newest allowed {allowed}"
            )

    if report.skipped or report.unparsable:
        out += ["", "Not checked:"]
        out += [f"  {s.subject} ({s.where}): {s.reason}" for s in report.skipped]
        if report.unparsable:
            listed = ", ".join(
                f"{name} ({count})" for name, count in sorted(report.unparsable.items())
            )
            out.append(f"  PyPI versions that are not valid version numbers: {listed}")

    if report.error is not None:
        out += ["", f"ERROR: {clean_block(report.error)}"]
    steps = next_steps(report)
    if steps:
        out += ["", "Next steps:"]
        out += [f"  {number}. {step}" for number, step in enumerate(steps, start=1)]
    else:
        out += ["", "Next steps: none."]
    out += ["", result_line(report)]
    return "\n".join(out)


def render_json(report: Report) -> str:
    """Render the report as one JSON object.

    Args:
        report: The report.

    Returns:
        The JSON text, ASCII only.
    """
    code = exit_code(report)
    data: dict[str, Any] = {
        "project": str(report.root) if report.root else None,
        "fix": report.fix,
        "result": {EXIT_CLEAN: "clean", EXIT_FINDINGS: "findings"}.get(code, "error"),
        "exit_code": code,
        "error": clean_block(report.error) if report.error is not None else None,
        "next_steps": next_steps(report),
        "files_changed": report.files_changed,
        "commands": list(report.commands),
        "changes": [{"where": c.where, "old": c.old, "new": c.new} for c in report.changes],
        "direct": {
            "lines_checked": report.lines_checked,
            "versions_checked": report.versions_checked,
            "findings": [
                {
                    "line": f.audit.line.text,
                    "where": f.audit.line.where,
                    "status": f.status,
                    "new_rule": f.new_text,
                    "note": f.note,
                    "vulnerable_versions": [
                        {
                            "version": v.release.text,
                            "yanked": v.release.yanked,
                            "advisories": list(v.advisories),
                        }
                        for v in f.audit.vulnerable
                    ],
                }
                for f in report.direct
            ],
        },
        "transitive": {
            "checked": report.transitive_checked,
            "findings": [
                {
                    "package": t.package.name,
                    "version": t.package.version,
                    "status": t.status,
                    "floor_line": t.new_text,
                    "add_to": list(t.targets),
                    "reason": clean(t.reason, limit=None),
                    "note": t.note,
                    "advisories": list(t.advisories),
                }
                for t in report.transitive
            ],
        },
        "security_floors": [
            {
                "package": f.name,
                "lines": [{"line": text, "where": where} for text, where in f.lines],
                "status": f.status,
                "reason": clean(f.reason, limit=None),
            }
            for f in report.floors
        ],
        "held_back": [
            {
                "line": a.line.text,
                "where": a.line.where,
                "newest": a.newest.text if a.newest else None,
                "newest_allowed": a.newest_allowed.text if a.newest_allowed else None,
            }
            for a in report.held_back
        ],
        "not_checked": [
            {"subject": s.subject, "where": s.where, "reason": s.reason} for s in report.skipped
        ],
        "unparsable_versions": dict(sorted(report.unparsable.items())),
        "advisories": {
            advisory_id: {
                "aliases": [clean(a) for a in advisory.aliases],
                "summary": clean(advisory.summary),
                "withdrawn": advisory.withdrawn,
                "fixed": [{"package": p, "version": clean(v)} for p, v in advisory.fixed],
            }
            for advisory_id, advisory in sorted(report.advisories.items())
        },
    }
    return json.dumps(data, indent=2, ensure_ascii=True)


def _direct_lines(finding: DirectFinding, advisories: dict[str, Advisory]) -> list[str]:
    """Render one direct finding.

    Args:
        finding: The finding.
        advisories: The details of every advisory found.

    Returns:
        The text lines, indented.
    """
    audit = finding.audit
    versions = ", ".join(
        v.release.text + (" (yanked)" if v.release.yanked else "") for v in audit.vulnerable
    )
    out = [
        f"  {audit.line.text} ({audit.line.where})",
        f"    Vulnerable allowed versions: {versions}",
    ]
    out += _advisory_lines(audit.advisories, audit.line.name, advisories)
    if finding.status == FIXED:
        out.append(f"    Fixed: {finding.new_text}")
    elif finding.status == SUGGESTED:
        out.append(f"    Suggested rule: {finding.new_text}")
    else:
        out.append(f"    Needs a decision: {finding.note}")
    return out


def _transitive_lines(finding: TransitiveFinding, advisories: dict[str, Advisory]) -> list[str]:
    """Render one transitive finding.

    The reason is cleaned, because it holds version text read from PyPI and uv.lock.

    Args:
        finding: The finding.
        advisories: The details of every advisory found.

    Returns:
        The text lines, indented.
    """
    out = [f"  {finding.package.name} {finding.package.version} (locked)"]
    if finding.reason:
        out.append(f"    Why: {clean(finding.reason, limit=None)}.")
    out += _advisory_lines(finding.advisories, finding.package.name, advisories)
    targets = ", ".join(finding.targets)
    if finding.status == FIXED:
        out.append(f'    Fixed: added the security floor "{finding.new_text}" to {targets}')
    elif finding.status == SUGGESTED:
        out.append(f'    Suggested: add the security floor "{finding.new_text}" to {targets}')
    else:
        out.append(f"    Needs a decision: {finding.note}")
    return out


def _floor_line(finding: FloorFinding) -> str:
    """Render one recorded security floor.

    The reason is cleaned, because it holds version text read from PyPI and uv.lock.

    Args:
        finding: The floor.

    Returns:
        The text line, indented.
    """
    if finding.lines:
        subject = ", ".join(f"{text} ({where})" for text, where in finding.lines)
    else:
        subject = f"{finding.name} (no dependency line)"
    reason = clean(finding.reason, limit=None)
    return f"  {subject}: {_FLOOR_LABELS[finding.status]} - {reason}."


def _advisory_lines(
    ids: tuple[str, ...], name: NormalizedName, advisories: dict[str, Advisory]
) -> list[str]:
    """Render one line per distinct advisory.

    Args:
        ids: The advisory IDs.
        name: The package name, normalized, for the fixed versions.
        advisories: The details of every advisory found.

    Returns:
        The text lines, indented.
    """
    out: list[str] = []
    for advisory_id in distinct_advisories(ids, advisories):
        advisory = advisories.get(advisory_id)
        if advisory is None:
            out.append(f"    {advisory_id}")
            continue
        aliases = f" (aliases: {clean(', '.join(advisory.aliases))})" if advisory.aliases else ""
        summary = clean(advisory.summary).rstrip(".") or "No summary"
        fixed = ", ".join(clean(v) for v in advisory.fixed_versions(name))
        fixed_text = f". Fixed in: {fixed}." if fixed else ". No fixed version listed."
        out.append(f"    {advisory_id}{aliases}: {summary}{fixed_text}")
    return out

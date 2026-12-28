"""Print the report for people.

The short report shows what needs action: the changes ``--fix`` made or would make, the packages
that were not checked, the decisions left to the user, and the result. The verbose report adds
the vulnerabilities and everything that needs no action.

The decisions are the last panel, so they are next to the prompt when the command ends.

Text from advisories, PyPI, uv.lock and uv is cleaned before it is printed, so it cannot change
the terminal.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from packaging.utils import NormalizedName

from audit_dependencies.checks import LineAudit, distinct_advisories
from audit_dependencies.errors import AuditError
from audit_dependencies.osv import Advisory
from audit_dependencies.project import FLOORS, dotted
from audit_dependencies.report import (
    DECISION,
    EXIT_CLEAN,
    FLOOR_KEPT,
    FLOOR_REMOVABLE,
    FLOOR_REMOVED,
    STEP_KEPT,
    SUGGESTED,
    Change,
    DirectFinding,
    FloorFinding,
    Report,
    TransitiveFinding,
    clean,
    clean_block,
    exit_code,
)
from audit_dependencies.style import Line, Output, Role, Rows, Span

RAISE, ADD, REMOVE = "raise", "add", "remove"
RECORD = dotted(FLOORS)
NO_LINE = "security floor record"
VERBOSE_HINT = "Run with --verbose for vulnerability details."
REVIEW = "review the changes, install the updated uv.lock and run the tests"
_FLOOR_LABELS = {
    FLOOR_KEPT: "still needed",
    FLOOR_REMOVABLE: "no longer needed, and --fix removes it",
    FLOOR_REMOVED: "removed",
}
_NAME = re.compile(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*(?:\s*\[[^\]]*\])?)\s*(.*)", re.DOTALL)


@dataclass(frozen=True)
class _Row:
    """One package's change, in every list that has the same change.

    Attributes:
        old: The dependency line before, or ``None`` for an added line.
        new: The dependency line after, or ``None`` for a removed line.
        where: The dependency lists, as dotted TOML keys.
    """

    old: str | None
    new: str | None
    where: tuple[str, ...]

    @property
    def verb(self) -> str:
        """Return what the change does: ``raise``, ``add`` or ``remove``."""
        if self.new is None:
            return REMOVE
        return ADD if self.old is None else RAISE


def print_text(report: Report, out: Output, *, verbose: bool = False) -> None:
    """Print the report.

    After an error the findings are incomplete, so only the verbose report shows them.

    Args:
        report: The report.
        out: Where to print.
        verbose: Also show the vulnerabilities and what needs no action.
    """
    changes = _changes(report)
    decisions = _decisions(report)
    _headline(report, out, verbose=verbose)
    if changes and (report.error is None or report.fix or verbose):
        title = "Changed" if report.fix else "--fix will change"
        gap = ": " if report.fix else " "
        out.panel(f"{title}{gap}{len(changes)}", [Rows(tuple(_cells(row) for row in changes))])
    if verbose:
        _print_details(report, out)
    _print_skipped(report, out, verbose=verbose)
    if decisions and (report.error is None or verbose):
        body = _separated([Span(subject, Role.STRONG), *notes] for subject, notes in decisions)
        if not verbose and _has_open_decision(report):
            body += ["", Span(VERBOSE_HINT, Role.DIM)]
        out.panel(f"Needs your decision: {len(decisions)}", body, Role.ATTENTION)
    if report.error is not None:
        _print_error(report, out)
    out.status(*_status(report, len(changes), len(decisions)))


def split_rule(text: str) -> tuple[str, str]:
    """Split a dependency line into its package name and the rest.

    Args:
        text: The line, such as ``requests[socks]>=2,<3``.

    Returns:
        The name with its extras, and the version rule with any marker.
    """
    match = _NAME.fullmatch(text)
    return (match[1], match[2]) if match else (text, "")


def _count(number: int, noun: str) -> str:
    """Write a number and its noun, with an ``s`` unless the number is 1.

    Args:
        number: The number.
        noun: The noun, singular.

    Returns:
        Such as ``2 changes``.
    """
    return f"{number} {noun}{'' if number == 1 else 's'}"


def _headline(report: Report, out: Output, *, verbose: bool) -> None:
    """Print the project and how much was checked.

    Args:
        report: The report.
        out: Where to print.
        verbose: Also show the project folder's path.
    """
    detail = ""
    if report.lines_checked or report.transitive_checked:
        detail = (
            f"{_count(report.lines_checked, 'direct line')}, "
            f"{_count(report.transitive_checked, 'transitive package')} checked"
        )
    if report.root is not None and verbose:
        detail = f"{detail} in {report.root}" if detail else str(report.root)
    out.headline(report.root.name if report.root else "(no project found)", detail)


def _changes(report: Report) -> list[_Row]:
    """List the changes that were made, or that ``--fix`` would make.

    With ``--fix`` they come from the edits, not the findings, because a run that stops on an
    error can have edits that no finding records. A stale floor record is not listed when its
    package gets a new floor, because the record is replaced, not removed.

    Args:
        report: The report.

    Returns:
        The changes: raised lines, then added ones, then removed ones.
    """
    edits: list[tuple[str | None, str | None, str]] = []
    if report.fix:
        edits += [(c.old, c.new, c.where) for c in report.changes if c.where != RECORD]
        removed = [f for f in report.floors if f.status == FLOOR_REMOVED and not f.lines]
    else:
        edits += [
            (f.audit.line.text, f.new_text, f.audit.line.where)
            for f in _lasting_direct(report)
            if f.status == SUGGESTED
        ]
        edits += [
            (None, f.new_text, where)
            for f in report.transitive
            if f.status == SUGGESTED
            for where in f.targets
        ]
        removed = [f for f in report.floors if f.status == FLOOR_REMOVABLE]
    added = {split_rule(new)[0] for old, new, _ in edits if new and old is None}
    for floor in removed:
        if not floor.lines and floor.name in added:
            continue
        edits += [(text, None, where) for text, where in floor.lines] or [
            (floor.name, None, NO_LINE)
        ]
    places: dict[tuple[str | None, str | None], list[str]] = {}
    for old, new, where in edits:
        places.setdefault((old, new), []).append(where)
    rows = [_Row(old, new, tuple(where)) for (old, new), where in places.items()]
    return sorted(rows, key=lambda row: (RAISE, ADD, REMOVE).index(row.verb))


def _cells(row: _Row) -> tuple[Line, ...]:
    """Write a change as table cells.

    Args:
        row: The change.

    Returns:
        The verb, the package, the version rules and the places.
    """
    old = clean(split_rule(row.old or "")[1], limit=None)
    new = clean(split_rule(row.new or "")[1], limit=None)
    rule: Line = Span(new, Role.ACCENT) if row.new else Span(old, Role.DIM)
    if row.old and row.new:
        rule = (Span(f"{old or '(any)'} -> ", Role.DIM), Span(new, Role.ACCENT))
    return (
        Span(row.verb, Role.DIM),
        Span(clean(split_rule(row.new or row.old or "")[0], limit=None), Role.STRONG),
        rule,
        Span(", ".join(row.where), Role.DIM),
    )


def _decisions(report: Report) -> list[tuple[str, list[str]]]:
    """List what the user must decide.

    A line can both allow a vulnerable version and hold back a newer release. That is one
    decision, with two notes.

    Args:
        report: The report.

    Returns:
        Each line or package, and its notes.
    """
    items: dict[str, list[str]] = {}
    for finding in _lasting_direct(report):
        if finding.status == DECISION:
            items.setdefault(_subject(finding.audit), []).append(_sentence(finding.note))
    for item in report.transitive:
        if item.status == DECISION:
            subject = f"{item.package.name} {item.package.version}"
            items.setdefault(subject, []).append(_sentence(item.note))
    removable = _removable_lines(report)
    for audit in report.held_back:
        if (audit.line.text, audit.line.where) in removable:
            continue
        newest = audit.newest.text if audit.newest else "a newer release"
        allowed = "No release is allowed now."
        if audit.newest_allowed:
            allowed = f"The newest allowed release is {audit.newest_allowed.text}."
        note = clean(f"The upper bound holds back {newest}. {allowed}", limit=None)
        items.setdefault(_subject(audit), []).append(note)
    return list(items.items())


def _removable_lines(report: Report) -> set[tuple[str, str]]:
    """Return the security floor lines that ``--fix`` would remove.

    Args:
        report: The report.

    Returns:
        The text and place of each line.
    """
    return {line for f in report.floors if f.status == FLOOR_REMOVABLE for line in f.lines}


def _lasting_direct(report: Report) -> list[DirectFinding]:
    """Return the direct findings about lines that ``--fix`` would keep.

    ``--fix`` removes the floors that are no longer needed before it checks the direct lines, so
    it neither raises them nor leaves a decision about them.

    Args:
        report: The report.

    Returns:
        The findings.
    """
    removable = _removable_lines(report)
    return [f for f in report.direct if (f.audit.line.text, f.audit.line.where) not in removable]


def _has_open_decision(report: Report) -> bool:
    """Tell whether a decision is about a vulnerability, not only an upper bound.

    Args:
        report: The report.

    Returns:
        ``True`` when a finding needs a decision.
    """
    statuses = {f.status for f in _lasting_direct(report)} | {f.status for f in report.transitive}
    return DECISION in statuses


def _subject(audit: LineAudit) -> str:
    """Name a dependency line and its place.

    Args:
        audit: The line's check result.

    Returns:
        Such as ``requests>=2 (project.dependencies)``.
    """
    return f"{clean(audit.line.text, limit=None)} ({audit.line.where})"


def _sentence(note: str) -> str:
    """Clean a note and start it with a capital letter.

    Args:
        note: The note.

    Returns:
        The sentence.
    """
    note = clean(note, limit=None)
    return note[:1].upper() + note[1:]


def _separated(groups: Iterable[Sequence[Line]]) -> list[Line | Rows]:
    """Join groups of lines, with an empty line between groups.

    Args:
        groups: The groups.

    Returns:
        The lines.
    """
    out: list[Line | Rows] = []
    for group in groups:
        out += ["", *group] if out else group
    return out


def _print_details(report: Report, out: Output) -> None:
    """Print the panels that only the verbose report has.

    Args:
        report: The report.
        out: Where to print.
    """
    groups = [_direct_lines(f, report.advisories) for f in report.direct]
    groups += [_transitive_lines(f, report.advisories) for f in report.transitive]
    if groups:
        out.panel("Vulnerabilities", _separated(groups))
    if report.floors:
        out.panel("Security floors", [_floor_line(floor) for floor in report.floors])
    if report.commands:
        out.panel("Commands run", list(report.commands))
    record = [_record_line(change) for change in report.changes if change.where == RECORD]
    if record:
        out.panel(f"Edits to [{RECORD}]", record)


def _print_skipped(report: Report, out: Output, *, verbose: bool) -> None:
    """Print what was not checked.

    Args:
        report: The report.
        out: Where to print.
        verbose: Show the full reasons and places, and the versions that cannot be parsed.
    """
    if report.skipped:
        items = [
            f"{s.subject} in {s.where} ({s.reason})"
            if verbose
            else f"{s.subject} ({s.reason.split(' (')[0]})"
            for s in report.skipped
        ]
        out.line(
            Span(f"Not checked: {clean('; '.join(dict.fromkeys(items)), limit=None)}", Role.DIM)
        )
    if report.unparsable and verbose:
        listed = ", ".join(f"{name} ({count})" for name, count in sorted(report.unparsable.items()))
        out.line(Span(f"PyPI versions that are not valid version numbers: {listed}", Role.DIM))


def _print_error(report: Report, out: Output) -> None:
    """Print why the audit stopped and what to do.

    Args:
        report: The report.
        out: Where to print.
    """
    body: list[Line | Rows] = [*clean_block(report.error or "").splitlines()]
    step = report.error_next_step or AuditError.next_step
    body += ["", (Span("Next step: ", Role.STRONG), clean(step, limit=None))]
    if report.files_changed:
        body += ["", STEP_KEPT]
    out.panel("Error", body, Role.BAD)


def _status(report: Report, changes: int, decisions: int) -> tuple[str, str, Role]:
    """Pick the result and what to do next.

    Args:
        report: The report.
        changes: The number of changes made, or that ``--fix`` would make.
        decisions: The number of decisions left.

    Returns:
        The label, the detail and the label's role.
    """
    if report.error is not None:
        return "ERROR", "the audit did not finish, so there is no result", Role.BAD
    is_clean = exit_code(report) == EXIT_CLEAN
    parts = ["no known-vulnerable versions allowed"] if is_clean else []
    if changes and not report.fix:
        parts.append(f"run with --fix to apply {_count(changes, 'change')}")
    if report.files_changed:
        parts.append(REVIEW)
    if decisions and is_clean:
        parts.append(f"{_count(decisions, 'upper bound')} to review")
    elif decisions:
        parts.append(f"{_count(decisions, 'decision')} left")
    if is_clean:
        return "CLEAN", ", ".join(parts), Role.GOOD
    return "FINDINGS", ", ".join(parts), Role.ATTENTION


def _direct_lines(finding: DirectFinding, advisories: dict[str, Advisory]) -> list[Line]:
    """Describe the vulnerable versions a direct line allows, or allowed.

    Args:
        finding: The finding.
        advisories: The details of every advisory found.

    Returns:
        The lines.
    """
    audit = finding.audit
    versions = ", ".join(
        v.release.text + (" (yanked)" if v.release.yanked else "") for v in audit.vulnerable
    )
    return [
        Span(_subject(audit), Role.STRONG),
        clean(f"Vulnerable allowed versions: {versions}", limit=None),
        *_advisory_lines(audit.advisories, audit.line.name, advisories),
    ]


def _transitive_lines(finding: TransitiveFinding, advisories: dict[str, Advisory]) -> list[Line]:
    """Describe why a transitive package needs, or needed, a security floor.

    Args:
        finding: The finding.
        advisories: The details of every advisory found.

    Returns:
        The lines.
    """
    package = finding.package
    out: list[Line] = [Span(f"{package.name} {package.version} (locked)", Role.STRONG)]
    if finding.reason:
        out.append(f"Why: {clean(finding.reason, limit=None)}.")
    return out + _advisory_lines(finding.advisories, package.name, advisories)


def _advisory_lines(
    ids: tuple[str, ...], name: NormalizedName, advisories: dict[str, Advisory]
) -> list[Line]:
    """Describe each distinct advisory in one line.

    Args:
        ids: The advisory IDs.
        name: The package name, normalized, for the fixed versions.
        advisories: The details of every advisory found.

    Returns:
        The lines.
    """
    out: list[Line] = []
    for advisory_id in distinct_advisories(ids, advisories):
        advisory = advisories.get(advisory_id)
        if advisory is None:
            out.append(advisory_id)
            continue
        aliases = f" (aliases: {clean(', '.join(advisory.aliases))})" if advisory.aliases else ""
        summary = clean(advisory.summary).rstrip(".") or "No summary"
        fixed = ", ".join(clean(v) for v in advisory.fixed_versions(name))
        fixed_text = f". Fixed in: {fixed}." if fixed else ". No fixed version listed."
        out.append((Span(advisory_id, Role.ACCENT), f"{aliases}: {summary}{fixed_text}"))
    return out


def _floor_line(finding: FloorFinding) -> Line:
    """Describe one recorded security floor.

    Args:
        finding: The floor.

    Returns:
        The line.
    """
    subject = f"{finding.name} (no dependency line)"
    if finding.lines:
        subject = ", ".join(f"{text} ({where})" for text, where in finding.lines)
    reason = clean(finding.reason, limit=None)
    return (
        Span(clean(subject, limit=None), Role.STRONG),
        f": {_FLOOR_LABELS[finding.status]} - {reason}.",
    )


def _record_line(change: Change) -> Line:
    """Describe one edit to the security floor record.

    Args:
        change: The edit.

    Returns:
        The line.
    """
    if change.new is None:
        text = f"removed {change.old}"
    elif change.old is None:
        text = f"added {change.new}"
    else:
        text = f"{change.old} -> {change.new}"
    return clean(text, limit=None)

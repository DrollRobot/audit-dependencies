"""Run the audit's steps in order.

Report-only mode:

1. Run ``uv lock --check``. Stop when uv.lock is missing or out of date.
2. Check whether each recorded security floor is still needed.
3. Check every allowed version of each direct dependency line.
4. Find the transitive packages that need a security floor, and work out where each floor
   would go. A package needs one when a package that depends on it allows a vulnerable
   version of it (see floors.py), or when its locked version is vulnerable. A package
   that has a floor needs another line in each list that installs it without one.

``--fix`` mode:

1. Run ``uv lock --upgrade``.
2. Check whether each recorded security floor is still needed. Remove the floor lines and
   records that are not, write pyproject.toml, and run ``uv lock``. This comes before step 3,
   so the command never raises a floor it is about to remove.
3. Check every allowed version of each direct dependency line. Raise the floors that need it,
   write pyproject.toml, and run ``uv lock``.
4. Find the transitive packages that need a security floor, as in report-only mode. Add a
   security floor line and record for each, write pyproject.toml, and run ``uv lock``.
5. Check the locked transitive versions, to confirm the fixes worked.
6. Bring each record entry up to date: ``safe-floor`` from the floor lines, ``used-by`` from
   the final uv.lock.

Before each step that changes files, the runner keeps a copy of pyproject.toml and uv.lock.
When the step fails, or is cancelled, it puts both files back.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Protocol

from packaging.utils import NormalizedName, canonicalize_name
from packaging.version import InvalidVersion, Version

from audit_dependencies.checks import (
    allowed_releases,
    audit_line,
    security_floor,
    transitive_floor,
)
from audit_dependencies.edit import (
    FloorEdit,
    LineEdit,
    apply_edits,
    check_new_rule,
    raise_floor,
    record_value,
    replace_file,
)
from audit_dependencies.errors import AuditError, ProjectError
from audit_dependencies.floors import (
    FLOOR_COMMENT,
    FloorCheck,
    Location,
    Parent,
    check_floor,
    conditional_note,
    floor_targets,
    missing_floor_lists,
    parents_of,
    pulled_in_by,
    safe_floor_of,
    unconditional_reach,
)
from audit_dependencies.osv import (
    Query,
    active_ids,
    fetch_advisories,
    query_batch,
)
from audit_dependencies.project import (
    FLOORS,
    LOCKFILE,
    PYPROJECT,
    DependencyLine,
    FloorRecord,
    LockedPackage,
    all_dependency_lines,
    dependency_lines,
    dotted,
    find_project,
    included_lists,
    project_name,
    read_floors,
    read_lock,
    read_toml,
    split_by_source,
    transitive_packages,
)
from audit_dependencies.pypi import (
    Release,
    Releases,
    fetch_releases,
    fetch_requires,
)
from audit_dependencies.report import (
    DECISION,
    FIXED,
    FLOOR_KEPT,
    FLOOR_REMOVABLE,
    FLOOR_REMOVED,
    SUGGESTED,
    Change,
    DirectFinding,
    FloorFinding,
    Report,
    TransitiveFinding,
)
from audit_dependencies.transport import Transport
from audit_dependencies.uv import UvRunner

UvFactory = Callable[[Path], UvRunner]

STALE_LOCK_NEXT_STEP = "Run `uv lock`, or run this command with --fix."
UPGRADE_NEXT_STEP = "Fix the problem uv reports above, then run this command again."
LOCK_CONFLICT_CAUSE = "Another package probably requires a version that the new floor excludes."
LOCK_CONFLICT_NEXT_STEP = (
    "Upgrade the package that requires the excluded version, if a newer release of it allows "
    "the new floor. Otherwise, decide whether to list the vulnerable package in [tool.uv] "
    "override-dependencies. An override replaces what every other package requires for it, so "
    "uv stops enforcing the other package's limit."
)
NO_SECURITY_FLOOR_NOTE = "no release above every vulnerable version is free of advisories."
LOCKED_REASON = "its locked version has advisories"


class Progress(Protocol):
    """Shows how far the audit is."""

    def stage(self, label: str, total: int | None = None) -> None:
        """Start a stage, which replaces the last one.

        Args:
            label: What the stage does.
            total: The number of items, or ``None`` when it is not known.
        """
        ...

    def advance(self) -> None:
        """Count one item of the current stage as done."""
        ...


class NoProgress:
    """Shows nothing."""

    def stage(self, label: str, total: int | None = None) -> None:
        """Ignore the stage.

        Args:
            label: What the stage does.
            total: The number of items, or ``None``.
        """

    def advance(self) -> None:
        """Ignore the item."""


def run_audit(
    start: Path,
    *,
    fix: bool,
    transport: Transport,
    uv_factory: UvFactory,
    progress: Progress | None = None,
) -> Report:
    """Run the audit and return its report.

    Errors do not escape: an :class:`AuditError` is stored in ``Report.error`` and its next step
    in ``Report.error_next_step``, together with whatever the audit found and changed before it
    stopped.

    Args:
        start: A folder inside the project.
        fix: Change pyproject.toml and uv.lock.
        transport: The HTTP client for PyPI and OSV.
        uv_factory: Returns a uv runner for the project folder.
        progress: Told about each stage and finished item, or ``None``.

    Returns:
        The report.
    """
    report = Report(fix=fix)
    try:
        _Audit(report, transport, progress or NoProgress()).run(start, uv_factory)
    except AuditError as error:
        report.error = str(error)
        report.error_next_step = error.next_step
    return report


@dataclass(frozen=True)
class _Backup:
    """Copies of files taken before a step that changes them.

    Attributes:
        files: Each file and its contents, or ``None`` when the file did not exist.
    """

    files: tuple[tuple[Path, bytes | None], ...]

    @classmethod
    def take(cls, *paths: Path) -> _Backup:
        """Copy the current contents of each file.

        Args:
            paths: The files.

        Returns:
            The copies.

        Raises:
            ProjectError: A file exists but cannot be read.
        """
        files: list[tuple[Path, bytes | None]] = []
        for path in paths:
            try:
                files.append((path, path.read_bytes() if path.exists() else None))
            except OSError as error:
                raise ProjectError(f"Cannot read {path}: {error}") from error
        return cls(tuple(files))

    def restore(self) -> None:
        """Put each file back. A file that did not exist is deleted."""
        for path, data in self.files:
            if data is None:
                path.unlink(missing_ok=True)
            else:
                replace_file(path, data)

    def differs(self) -> bool:
        """Tell whether any file now differs from its copy.

        Returns:
            ``True`` when a file's contents changed, it was created or deleted, or it can no
            longer be read.
        """
        try:
            return any(
                (path.read_bytes() if path.exists() else None) != data for path, data in self.files
            )
        except OSError:
            return True


class _Audit:
    """One run of the audit. Holds what the steps share."""

    def __init__(self, report: Report, transport: Transport, progress: Progress) -> None:
        """Set up the run.

        Args:
            report: The report to fill in.
            transport: The HTTP client for PyPI and OSV.
            progress: Told about each stage and finished item.
        """
        self.report = report
        self.transport = transport
        self.progress = progress
        self.releases: dict[NormalizedName, Releases] = {}
        self.requires: dict[tuple[NormalizedName, str], tuple[str, ...] | None] = {}
        self.answers: dict[Query, frozenset[str]] = {}
        self.targets: dict[NormalizedName, tuple[Location, ...]] = {}

    def run(self, start: Path, uv_factory: UvFactory) -> None:
        """Find the project, run every step, and record whether the files changed.

        ``Report.files_changed`` is set even when a step fails, because a failed step can
        follow steps whose changes were kept.

        Args:
            start: A folder inside the project.
            uv_factory: Returns a uv runner for the project folder.

        Raises:
            AuditError: A step failed.
        """
        root = find_project(start)
        self.report.root = root
        self.pyproject = root / PYPROJECT
        self.lockfile = root / LOCKFILE
        self.uv = uv_factory(root)
        original = _Backup.take(self.pyproject, self.lockfile)
        try:
            self._steps(original)
        finally:
            self.report.files_changed = original.differs()

    def _steps(self, original: _Backup) -> None:
        """Run every step after the project is found.

        Args:
            original: Copies of pyproject.toml and uv.lock from before the run.

        Raises:
            AuditError: A step failed.
        """
        if self.report.fix:
            self._lock(("lock", "--upgrade"), original, "", UPGRADE_NEXT_STEP)
        else:
            self.progress.stage("Checking uv.lock")
            result = self.uv.run("lock", "--check")
            if not result.ok:
                raise ProjectError(
                    f"{LOCKFILE} is missing or out of date. uv said:\n{result.output}",
                    next_step=STALE_LOCK_NEXT_STEP,
                )

        own_name = project_name(read_toml(self.pyproject))
        self._check_floors(own_name)

        data = read_toml(self.pyproject)
        lines, skipped = dependency_lines(data, own_name)
        checked, not_from_pypi = split_by_source(lines, read_lock(self.lockfile))
        self.report.skipped += skipped + not_from_pypi
        direct_names = {line.name for line in lines} | {s.name for s in skipped if s.name}

        edits = self._audit_direct(checked)
        if self.report.fix and edits:
            self._write(edits)
            self.report.direct = [
                replace(f, status=FIXED) if f.status == SUGGESTED else f for f in self.report.direct
            ]

        packages, skipped_locked = transitive_packages(
            read_lock(self.lockfile), direct_names, own_name
        )
        self.report.skipped += skipped_locked
        findings = self._place_floors(self._audit_transitive(packages, own_name), own_name)
        findings += self._audit_floor_lists(own_name)
        if self.report.fix:
            findings = self._fix_transitive(findings, direct_names, own_name)
            self._refresh_records(own_name)
        self.report.transitive = findings

    def _check_floors(self, own_name: NormalizedName) -> None:
        """Check whether each recorded security floor is still needed.

        Fills in ``Report.floors``. With --fix, removes the floor lines and records that are no
        longer needed, and runs ``uv lock``.

        Args:
            own_name: The project's normalized name.

        Raises:
            AuditError: Reading the project or a lookup failed, or the removal failed.
        """
        data = read_toml(self.pyproject)
        floors = read_floors(data)
        if not floors:
            return
        self.progress.stage("Checking security floors", len(floors))
        all_lines = all_dependency_lines(data)
        locked = read_lock(self.lockfile)
        direct, _ = dependency_lines(data, own_name)
        checked, _ = split_by_source(direct, locked)

        findings: list[FloorFinding] = []
        edits: list[LineEdit] = []
        floor_edits: list[FloorEdit] = []
        for name in self._counted(floors):
            mine = [line for line in all_lines if line.name == name]
            if mine:
                check = self._floor_check(name, locked, checked, own_name)
            else:
                check = FloorCheck(False, f"no dependency line for {name} in {PYPROJECT}")
            status = FLOOR_KEPT if check.needed else FLOOR_REMOVABLE
            lines = tuple((line.text, line.where) for line in mine)
            findings.append(FloorFinding(name, lines, status, check.reason))
            if not check.needed:
                edits += [LineEdit(line.location, line.index, line.text, None) for line in mine]
                floor_edits.append(FloorEdit(name, None))
        self.report.floors = findings
        if not self.report.fix or not floor_edits:
            return
        self._write(
            edits,
            floor_edits,
            cause="",
            next_step=UPGRADE_NEXT_STEP,
        )
        self.report.floors = [
            replace(f, status=FLOOR_REMOVED) if f.status == FLOOR_REMOVABLE else f for f in findings
        ]

    def _floor_check(
        self,
        name: NormalizedName,
        locked: Sequence[LockedPackage],
        direct: Sequence[DependencyLine],
        own_name: NormalizedName,
        vulnerable: Sequence[Release] | None = None,
    ) -> FloorCheck:
        """Decide whether one package needs a security floor.

        Args:
            name: The package, normalized.
            locked: The packages in uv.lock, with their edges.
            direct: The direct dependency lines whose packages come from PyPI.
            own_name: The project's normalized name.
            vulnerable: The package's releases that have advisories, or ``None`` to ask OSV.

        Returns:
            The decision.

        Raises:
            AuditError: A lookup failed.
        """
        found = parents_of(name, locked, own_name)
        if not found:
            return check_floor(name, [], (), (), self._requires)
        if not all(p.from_pypi for p in locked if p.name == name):
            return FloorCheck(True, f"{name} does not come from PyPI in {LOCKFILE}")
        merged: dict[NormalizedName, tuple[bool, set[str]]] = {}
        for package in found:
            from_pypi, versions = merged.get(package.name, (True, set()))
            specifiers = [
                line.requirement.specifier for line in direct if line.name == package.name
            ]
            if package.from_pypi and specifiers:
                releases = self._releases(package.name).releases
                for specifier in specifiers:
                    versions |= {r.text for r in allowed_releases(specifier, releases)}
            elif package.version is not None:
                versions.add(package.version)
            merged[package.name] = (from_pypi and package.from_pypi, versions)
        parents = [
            Parent(parent, from_pypi, tuple(sorted(versions, key=_sort_key)))
            for parent, (from_pypi, versions) in merged.items()
        ]
        releases = self._releases(name).releases
        if vulnerable is None:
            answers = self._ask_osv(Query(name, r.text) for r in releases)
            vulnerable = [r for r in releases if answers[Query(name, r.text)]]
        return check_floor(name, parents, releases, vulnerable, self._requires)

    def _requires(self, name: NormalizedName, version: str) -> tuple[str, ...] | None:
        """Return a release's dependency rules, reading them from PyPI the first time.

        Args:
            name: The package name, normalized.
            version: The version text.

        Returns:
            The release's ``Requires-Dist`` strings, or ``None`` when PyPI lists none.

        Raises:
            AuditError: The lookup failed.
        """
        key = (name, version)
        if key not in self.requires:
            self.requires[key] = fetch_requires(self.transport, name, version)
        return self.requires[key]

    def _audit_direct(self, lines: Sequence[DependencyLine]) -> list[LineEdit]:
        """Check every allowed version of each direct dependency line.

        Fills in the direct findings and the held-back lines.

        Args:
            lines: The lines to check.

        Returns:
            One edit for each line that has a new floor. The line keeps its comment as it is.

        Raises:
            AuditError: A lookup failed, or a rewritten line failed its checks.
        """
        names = sorted({line.name for line in lines})
        self._read_releases(names, "direct dependencies")
        queries = [
            Query(line.name, release.text)
            for line in lines
            for release in allowed_releases(
                line.requirement.specifier, self._releases(line.name).releases
            )
        ]
        found = self._ask_osv(queries, "direct dependencies")
        self.report.lines_checked = len(lines)
        self.report.versions_checked = len(set(queries))

        edits: list[LineEdit] = []
        for line in lines:
            releases = self._releases(line.name)
            audit = audit_line(line, releases, found)
            if audit.held_back:
                self.report.held_back.append(audit)
            if not audit.vulnerable:
                continue
            if audit.floor is None:
                self.report.direct.append(
                    DirectFinding(audit, DECISION, None, _no_floor_note(line))
                )
                continue
            new = raise_floor(line.text, audit.floor.version)
            vulnerable = {v.release.version for v in audit.vulnerable}
            check_new_rule(line.text, new, releases.releases, vulnerable)
            self.report.direct.append(DirectFinding(audit, SUGGESTED, new))
            edits.append(LineEdit(line.location, line.index, line.text, new))
        return edits

    def _audit_transitive(
        self, packages: Sequence[LockedPackage], own_name: NormalizedName
    ) -> list[TransitiveFinding]:
        """Find the transitive packages that need a security floor.

        A package needs one when a package that depends on it allows a release with an
        advisory, or a rule cannot be read (see :func:`check_floor`), or when its locked version
        has an advisory. The locked version counts on its own, so a vulnerable locked version is
        never missed, even when PyPI's dependency data for a parent is not what uv used.

        Every release of every transitive package is sent to OSV. Only the packages with a
        vulnerable release need their parents' rules, read from PyPI.

        Args:
            packages: The locked transitive packages, one entry per locked version.
            own_name: The project's normalized name.

        Returns:
            One finding per package that needs a floor. Its status is ``suggested`` when a
            release above every vulnerable one has no advisory, else ``decision``.

        Raises:
            AuditError: Reading the project or a lookup failed.
        """
        names = list(dict.fromkeys(package.name for package in packages))
        self.report.transitive_checked = len(names)
        if not names:
            return []
        self._read_releases(names, "transitive dependencies")
        queries = [Query(n, r.text) for n in names for r in self._releases(n).releases]
        queries += [Query(p.name, _version_text(p)) for p in packages]
        found = self._ask_osv(queries, "transitive dependencies")
        vulnerable = {
            n: [r for r in self._releases(n).releases if found[Query(n, r.text)]] for n in names
        }
        self.progress.stage("Checking transitive dependencies", len(names))
        locked = read_lock(self.lockfile)
        direct, _ = dependency_lines(read_toml(self.pyproject), own_name)
        checked, _ = split_by_source(direct, locked)

        findings: list[TransitiveFinding] = []
        for name in self._counted(names):
            mine = [p for p in packages if p.name == name]
            bad_locked = [p for p in mine if found[Query(name, _version_text(p))]]
            if not vulnerable[name] and not bad_locked:
                continue
            check = self._floor_check(name, locked, checked, own_name, vulnerable[name])
            if not check.needed and not bad_locked:
                continue
            shown: Sequence[Release] = ()
            if check.allowed:
                shown = check.allowed
            elif check.needed:
                shown = vulnerable[name]
            ids = {i for r in shown for i in found[Query(name, r.text)]}
            ids |= {i for p in bad_locked for i in found[Query(name, _version_text(p))]}
            bad = {r.version for r in vulnerable[name]} | {_locked_version(p) for p in bad_locked}
            with_pre = any(_locked_version(p).is_prerelease for p in mine)
            floor = security_floor(self._releases(name).releases, bad, with_pre)
            findings.append(
                TransitiveFinding(
                    mine[0],
                    tuple(sorted(ids)),
                    floor,
                    SUGGESTED if floor else DECISION,
                    f"{name}>={floor.version}" if floor else None,
                    "" if floor else NO_SECURITY_FLOOR_NOTE,
                    reason=check.reason if check.needed else LOCKED_REASON,
                )
            )
        return findings

    def _audit_floor_lists(self, own_name: NormalizedName) -> list[TransitiveFinding]:
        """Find the dependency lists that install a floored package but have no floor line.

        Only floors that are still needed count. Packages that do not come from PyPI are left
        out, because their releases cannot be looked up.

        Args:
            own_name: The project's normalized name.

        Returns:
            One finding per package, with the lists that need a line. Its status is
            ``suggested`` when a release above every vulnerable one has no advisory, else
            ``decision``.

        Raises:
            AuditError: Reading the project or a lookup failed.
        """
        data = read_toml(self.pyproject)
        lines = all_dependency_lines(data)
        locked = read_lock(self.lockfile)
        includes = included_lists(data, own_name)
        findings: list[TransitiveFinding] = []
        for floor in self.report.floors:
            name = canonicalize_name(floor.name)
            mine = [package for package in locked if package.name == name]
            if floor.status != FLOOR_KEPT or not mine or not all(p.from_pypi for p in mine):
                continue
            missing = missing_floor_lists(name, lines, locked, includes, own_name)
            if not missing:
                continue
            releases = self._releases(name).releases
            found = self._ask_osv(Query(name, r.text) for r in releases)
            vulnerable = {r.version for r in releases if found[Query(name, r.text)]}
            with_pre = any(_locked_version(p).is_prerelease for p in mine)
            start = security_floor(releases, vulnerable, with_pre)
            places = ", ".join(dotted(location) for location in missing)
            self.targets[name] = missing
            findings.append(
                TransitiveFinding(
                    mine[0],
                    tuple(sorted({i for r in releases for i in found[Query(name, r.text)]})),
                    start,
                    SUGGESTED if start else DECISION,
                    f"{name}>={start.version}" if start else None,
                    "" if start else NO_SECURITY_FLOOR_NOTE,
                    tuple(dotted(location) for location in missing) if start else (),
                    f"{floor.reason}, and {places} has no floor line for it",
                )
            )
        return findings

    def _used_by(
        self, own_name: NormalizedName, floored: set[NormalizedName]
    ) -> dict[NormalizedName, tuple[NormalizedName, ...]]:
        """Return, for each locked package, the project's own dependencies that pull it in.

        Args:
            own_name: The project's normalized name.
            floored: The packages that have, or are getting, a security floor. Their lines are
                not the project's own dependencies.

        Returns:
            Each package and the names of the lines that pull it in, sorted.

        Raises:
            AuditError: pyproject.toml or uv.lock cannot be read.
        """
        roots = all_dependency_lines(read_toml(self.pyproject))
        return pulled_in_by(roots, read_lock(self.lockfile), {own_name, *floored})

    def _refresh_records(self, own_name: NormalizedName) -> None:
        """Bring each security floor record entry up to date.

        ``safe-floor`` comes from the package's floor lines, and ``used-by`` from the final
        uv.lock. Only the record changes, and uv ignores it, so ``uv lock`` is not run.

        Args:
            own_name: The project's normalized name.

        Raises:
            AuditError: Reading or writing pyproject.toml failed.
        """
        data = read_toml(self.pyproject)
        recorded = read_floors(data)
        if not recorded:
            return
        lines = all_dependency_lines(data)
        used_by = self._used_by(own_name, set(recorded))
        floor_edits: list[FloorEdit] = []
        for name, old in recorded.items():
            mine = [line for line in lines if line.name == name]
            new = FloorRecord(safe_floor_of(mine), used_by.get(name, ()))
            if new != old:
                floor_edits.append(FloorEdit(name, new))
        if floor_edits:
            self._write([], floor_edits, relock=False)

    def _audit_locked(self, packages: Sequence[LockedPackage]) -> list[TransitiveFinding]:
        """Check the locked version of each transitive package.

        Args:
            packages: The locked packages to check.

        Returns:
            One finding for each locked version with advisories. Its status is ``suggested``
            when a newer release has no advisory, else ``decision``.

        Raises:
            AuditError: A lookup failed.
        """
        if not packages:
            return []
        found = self._ask_osv(
            (Query(p.name, _version_text(p)) for p in packages), "the new locked versions"
        )
        findings: list[TransitiveFinding] = []
        for package in packages:
            ids = found[Query(package.name, _version_text(package))]
            if not ids:
                continue
            floor = self._lowest_clean_newer(package)
            findings.append(
                TransitiveFinding(
                    package,
                    tuple(sorted(ids)),
                    floor,
                    SUGGESTED if floor else DECISION,
                    f"{package.name}>={floor.version}" if floor else None,
                    "" if floor else "no newer release is free of these advisories.",
                )
            )
        return findings

    def _place_floors(
        self, findings: list[TransitiveFinding], own_name: NormalizedName
    ) -> list[TransitiveFinding]:
        """Work out which dependency lists each suggested security floor goes in.

        A finding whose package no list installs without a condition becomes ``decision``.

        Args:
            findings: The transitive findings.
            own_name: The project's normalized name.

        Returns:
            The findings, with the target lists filled in.

        Raises:
            AuditError: pyproject.toml or uv.lock cannot be read.
        """
        if not any(f.status == SUGGESTED for f in findings):
            return findings
        data = read_toml(self.pyproject)
        reach = unconditional_reach(all_dependency_lines(data), read_lock(self.lockfile), own_name)
        includes = included_lists(data, own_name)
        placed: list[TransitiveFinding] = []
        for finding in findings:
            name = finding.package.name
            targets = floor_targets(name, reach, includes) if finding.status == SUGGESTED else ()
            if finding.status != SUGGESTED:
                placed.append(finding)
            elif not targets:
                placed.append(
                    replace(finding, status=DECISION, new_text=None, note=conditional_note(name))
                )
            else:
                self.targets[name] = targets
                placed.append(replace(finding, targets=tuple(dotted(t) for t in targets)))
        return placed

    def _fix_transitive(
        self,
        findings: list[TransitiveFinding],
        direct_names: set[NormalizedName],
        own_name: NormalizedName,
    ) -> list[TransitiveFinding]:
        """Add security floor lines and records, re-lock, and check again.

        Args:
            findings: The transitive findings, with their target lists.
            direct_names: The normalized names of every direct dependency.
            own_name: The project's normalized name.

        Returns:
            The findings after the fix: ``fixed`` for each added floor whose package's new
            locked version has no advisory; ``decision`` for each added floor whose package is
            still vulnerable, and for each package found vulnerable only after re-locking; the
            findings that were already ``decision``, unchanged.

        Raises:
            AuditError: Writing, re-locking or a lookup failed.
        """
        planned = {
            f.package.name: (f.new_text, str(f.floor.version))
            for f in findings
            if f.status == SUGGESTED and f.new_text is not None and f.floor is not None
        }
        if not planned:
            return findings
        line_for = {name: text for name, (text, _) in planned.items()}
        recorded = read_floors(read_toml(self.pyproject))
        used_by = self._used_by(own_name, {*recorded, *line_for})
        edits = [
            LineEdit(location, None, None, text, FLOOR_COMMENT)
            for name, text in line_for.items()
            for location in self.targets[name]
        ]
        floor_edits = [
            FloorEdit(name, FloorRecord(version, used_by.get(name, ())))
            for name, (_, version) in planned.items()
        ]
        self._write(edits, floor_edits)

        packages, _ = transitive_packages(read_lock(self.lockfile), direct_names, own_name)
        recheck = self._audit_locked(packages)
        still = {f.package.name: f for f in recheck}
        result: list[TransitiveFinding] = []
        for finding in findings:
            name = finding.package.name
            if name not in line_for:
                result.append(finding)
            elif name in still:
                note = f"still has advisories after adding {line_for[name]}."
                result.append(
                    replace(
                        still[name],
                        status=DECISION,
                        new_text=None,
                        note=note,
                        reason=finding.reason,
                    )
                )
            else:
                result.append(replace(finding, status=FIXED))
        known = {f.package.name for f in findings}
        for finding in recheck:
            if finding.package.name in known:
                continue
            note = finding.note
            if finding.floor is not None:
                note = "has advisories after re-locking. Run this command again."
            result.append(replace(finding, status=DECISION, new_text=None, note=note))
        return result

    def _lowest_clean_newer(self, package: LockedPackage) -> Release | None:
        """Return the lowest release above a package's locked version that has no advisory.

        Args:
            package: The locked package.

        Returns:
            The release, or ``None`` when every newer release has advisories.

        Raises:
            AuditError: A lookup failed.
        """
        locked = _locked_version(package)
        releases = self._releases(package.name).releases
        newer = [
            r
            for r in releases
            if r.version > locked and (locked.is_prerelease or not r.version.is_prerelease)
        ]
        if not newer:
            return None
        found = self._ask_osv(Query(package.name, r.text) for r in newer)
        vulnerable = {r.version for r in newer if found[Query(package.name, r.text)]}
        return transitive_floor(locked, releases, vulnerable)

    def _releases(self, name: NormalizedName) -> Releases:
        """Return a package's releases, reading them from PyPI the first time.

        Args:
            name: The package name, normalized.

        Returns:
            The releases.

        Raises:
            AuditError: The lookup failed.
        """
        if name not in self.releases:
            releases = fetch_releases(self.transport, name)
            self.releases[name] = releases
            if releases.unparsable:
                self.report.unparsable[name] = len(releases.unparsable)
        return self.releases[name]

    def _read_releases(self, names: Sequence[NormalizedName], about: str) -> None:
        """Read the releases of several packages from PyPI, as one stage.

        Args:
            names: The package names, normalized.
            about: What the packages are, for the stage's label.

        Raises:
            AuditError: A lookup failed.
        """
        self.progress.stage(f"Reading {about}", len(names))
        for name in self._counted(names):
            self._releases(name)

    def _counted[Item](self, items: Iterable[Item]) -> Iterator[Item]:
        """Loop over the current stage's items, counting each one after its turn.

        Args:
            items: The items.

        Yields:
            Each item.
        """
        for item in items:
            yield item
            self.progress.advance()

    def _ask_osv(
        self, queries: Iterable[Query], about: str | None = None
    ) -> dict[Query, frozenset[str]]:
        """Ask OSV about each query, and read the details of each new advisory.

        Each query is sent once per run. Later calls reuse the earlier answers.

        Args:
            queries: The questions.
            about: What the questions are about, for the stage's label. ``None`` starts no
                stage, for a lookup that is part of another stage.

        Returns:
            The advisory IDs for each query, withdrawn ones removed.

        Raises:
            AuditError: A lookup failed.
        """
        unique = list(dict.fromkeys(queries))
        new = [query for query in unique if query not in self.answers]
        if new:
            if about is not None:
                self.progress.stage(f"Asking OSV about {about}")
            found = query_batch(self.transport, new)
            new_ids = {i for ids in found.values() for i in ids} - self.report.advisories.keys()
            if new_ids:
                on_read = None
                if about is not None:
                    self.progress.stage("Reading vulnerability details", len(new_ids))
                    on_read = self.progress.advance
                self.report.advisories.update(fetch_advisories(self.transport, new_ids, on_read))
            self.answers.update(found)
        return active_ids({q: self.answers[q] for q in unique}, self.report.advisories)

    def _write(
        self,
        edits: Sequence[LineEdit],
        floor_edits: Sequence[FloorEdit] = (),
        *,
        cause: str = LOCK_CONFLICT_CAUSE,
        next_step: str = LOCK_CONFLICT_NEXT_STEP,
        relock: bool = True,
    ) -> None:
        """Apply edits to pyproject.toml, then run ``uv lock``.

        By default the error for a failed ``uv lock`` says that another package probably
        requires a version a new floor excludes, because most edits raise or add a floor. The
        error also names the lines the step tried to write.

        Args:
            edits: The changes to dependency lines.
            floor_edits: The changes to the security floor record.
            cause: The likely reason for a failed ``uv lock``, or ``""``.
            next_step: What to do when ``uv lock`` fails.
            relock: Run ``uv lock``. Leave it out only when nothing uv reads changes.

        Raises:
            AuditError: The edits failed their checks, or ``uv lock`` failed. Both files are put
                back as they were before this step.
        """
        try:
            text = self.pyproject.read_bytes().decode("utf-8")
        except (OSError, UnicodeDecodeError) as error:  # fmt: skip
            raise ProjectError(f"Cannot read {self.pyproject}: {error}") from error
        recorded = read_floors(read_toml(self.pyproject))
        new_text = apply_edits(text, edits, floor_edits)
        backup = _Backup.take(self.pyproject, self.lockfile)
        try:
            replace_file(self.pyproject, new_text.encode("utf-8"))
        except BaseException:
            backup.restore()
            raise
        if relock:
            tried = ", ".join(dict.fromkeys(edit.new for edit in edits if edit.new))
            if tried:
                cause = f"{cause} This step tried: {tried}.".strip()
            self._lock(("lock",), backup, cause, next_step)
        self.report.changes += [Change(dotted(e.location), e.old, e.new) for e in edits]
        for floor_edit in floor_edits:
            old = recorded.get(floor_edit.name)
            new = floor_edit.record
            self.report.changes.append(
                Change(
                    dotted(FLOORS),
                    None if old is None else _entry_text(floor_edit.name, old),
                    None if new is None else _entry_text(floor_edit.name, new),
                )
            )

    def _lock(self, args: tuple[str, ...], backup: _Backup, cause: str, next_step: str) -> None:
        """Run a uv command that changes uv.lock. Put the files back when it fails.

        Args:
            args: The arguments after ``uv``.
            backup: Copies of the files from before this step.
            cause: The likely reason for a failure, added to the error, or ``""``.
            next_step: What to do when the command fails.

        Raises:
            AuditError: The command failed.
        """
        command = "uv " + " ".join(args)
        self.progress.stage(f"Running {command}")
        try:
            result = self.uv.run(*args)
        except BaseException:
            backup.restore()
            raise
        if not result.ok:
            backup.restore()
            message = (
                f"`{command}` failed. pyproject.toml and uv.lock were put back as they were "
                "before this step."
            )
            if cause:
                message += f" {cause}"
            raise AuditError(f"{message}\nuv said:\n{result.output}", next_step=next_step)
        self.report.commands.append(command)


def _entry_text(name: str, record: FloorRecord) -> str:
    """Write one security floor record entry the way the report shows it.

    Args:
        name: The package name.
        record: The entry.

    Returns:
        Such as ``urllib3 = { safe-floor = "2.8.0", used-by = ["requests"] }``.
    """
    return f"{name} = {record_value(record)}"


def _sort_key(version: str) -> tuple[int, Version | str]:
    """Sort version texts oldest first, putting texts that are not versions last.

    Args:
        version: A version text.

    Returns:
        The sort key.
    """
    try:
        return (0, Version(version))
    except InvalidVersion:
        return (1, version)


def _no_floor_note(line: DependencyLine) -> str:
    """Explain why a vulnerable direct line has no new floor.

    Args:
        line: The line.

    Returns:
        The explanation.
    """
    pins = [s for s in line.requirement.specifier if s.operator in ("==", "===")]
    if pins and not any(s.version.endswith(".*") for s in pins):
        return "the line pins a vulnerable version. Choose a fixed version and change the pin."
    return (
        "no allowed version is above every vulnerable one. The fix needs a higher upper bound, "
        "or no fixed release exists yet."
    )


def _version_text(package: LockedPackage) -> str:
    """Return a locked package's version text.

    Args:
        package: The locked package.

    Returns:
        The version text.

    Raises:
        ProjectError: uv.lock records no version for the package.
    """
    if package.version is None:
        raise ProjectError(f"{LOCKFILE}: {package.name} has no version")
    return package.version


def _locked_version(package: LockedPackage) -> Version:
    """Return a locked package's version, parsed.

    Args:
        package: The locked package.

    Returns:
        The version.

    Raises:
        ProjectError: The version is missing or not a valid version.
    """
    text = _version_text(package)
    try:
        return Version(text)
    except InvalidVersion as error:
        raise ProjectError(
            f"{LOCKFILE}: {package.name} has version {text!r}, which is not valid"
        ) from error

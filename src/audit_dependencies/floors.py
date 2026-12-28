"""Decide whether a package needs a security floor, and where a new one goes.

A security floor is a dependency line this command adds for a transitive dependency that can be
installed at a vulnerable version. It goes in a dependency list that is published with the
package, so every install gets a fixed version, not only installs from uv.lock.

Where a new floor goes. Each dependency line in pyproject.toml is a starting point. From there,
the dependency edges in uv.lock are followed, but only edges with no marker, from lines with no
marker. A package reached that way is installed whenever its list is installed. The floor goes
in the first of these that reaches the package:

1. ``[project] dependencies``. Every install gets it, so no other list needs the floor.
2. Each extra that reaches it. Every install of that extra gets it.
3. Each dependency group that reaches it. Groups are not published, so this protects only the
   project's own environments.

A chosen list that includes another chosen list gets no floor line, because the included
list's line is installed with it. A group includes another with ``{include-group = ...}``. A
list includes an extra with a line that names the project and that extra, such as
``demo[cli]``.

A package that no list reaches without a marker gets no floor. A floor line without the same
marker would install the package where it is not needed.

A package that already has floor lines gets another one when a list that needs the floor, by the
same order, is not covered. For example, a package floored only in a group needs a line in
``[project] dependencies`` when a new runtime dependency installs it.

One test decides both whether a transitive package gets a new floor and whether a recorded floor
stays, so a floor added on one run is not removed on the next. Package X needs no floor when
either of these is true:

1. Nothing in uv.lock other than the project depends on X.
2. Every package that depends on X ("parent") has a rule for X that already excludes every
   release of X with an advisory. A direct parent is checked at every version its lines allow,
   a transitive parent at its locked version.

Every requirement on X counts, whatever its marker. When a parent's rule cannot be read, X needs
a floor. Both choices can only keep a floor longer than needed, never leave one out.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import NormalizedName, canonicalize_name
from packaging.version import Version

from audit_dependencies.checks import allowed_releases
from audit_dependencies.project import (
    DEPENDENCIES,
    DEPENDENCY_GROUPS,
    FLOORS,
    OPTIONAL_DEPENDENCIES,
    DependencyLine,
    Edge,
    LockedPackage,
    dotted,
)
from audit_dependencies.pypi import Release

FLOOR_COMMENT = "added by audit-dependencies"
LISTED_VERSIONS = 3
_NAME = re.compile(r"^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)")

Location = tuple[str, ...]
RequiresLookup = Callable[[NormalizedName, str], tuple[str, ...] | None]


@dataclass(frozen=True)
class Parent:
    """A package that depends on a floored package, and the versions whose rules count.

    Attributes:
        name: The package name, normalized.
        from_pypi: uv.lock records it as coming from PyPI. Only then can its rules be read.
        versions: The version texts whose rules to read, oldest first.
    """

    name: NormalizedName
    from_pypi: bool
    versions: tuple[str, ...]


@dataclass(frozen=True)
class FloorCheck:
    """Whether a package needs a security floor, and why.

    Attributes:
        needed: The package needs a floor.
        reason: Why, in one sentence without a final period.
        allowed: The vulnerable releases the rule named in *reason* allows. Empty when no rule
            allows one, or when a rule cannot be read.
    """

    needed: bool
    reason: str
    allowed: tuple[Release, ...] = ()


def conditional_note(name: NormalizedName) -> str:
    """Explain why a transitive package that needs a floor gets no floor line.

    Args:
        name: The package name.

    Returns:
        The note.
    """
    return (
        f"no dependency list installs {name} without a condition (a platform, Python version "
        "or extra marker). Add a floor line with a matching marker by hand, and record it in "
        f"[{dotted(FLOORS)}]."
    )


def unconditional_reach(
    roots: Sequence[DependencyLine], locked: Sequence[LockedPackage], own_name: NormalizedName
) -> dict[Location, set[NormalizedName]]:
    """Return, for each dependency list, the packages its lines install without a condition.

    Args:
        roots: Every dependency line in pyproject.toml.
        locked: The packages in uv.lock, with their edges.
        own_name: The project's normalized name. Lines that name the project are skipped,
            because the lines of the list they name are roots of their own.

    Returns:
        Each list's TOML keys, in file order, and the packages it reaches.
    """
    nodes = _by_name(locked)
    reach: dict[Location, set[NormalizedName]] = {}
    for line in roots:
        found = reach.setdefault(line.location, set())
        if line.name == own_name or line.requirement.marker is not None:
            continue
        start = Edge(line.name, extras=tuple(sorted(line.requirement.extras)))
        found |= _walk(nodes, start)
    return reach


def pulled_in_by(
    roots: Sequence[DependencyLine],
    locked: Sequence[LockedPackage],
    skip: Collection[NormalizedName],
) -> dict[NormalizedName, tuple[NormalizedName, ...]]:
    """Return, for each locked package, the project's own dependencies that pull it in.

    This fills in ``used-by`` in the security floor record, which is for people, so every
    path counts: every line, and every edge, whatever its marker.

    Args:
        roots: Every dependency line in pyproject.toml.
        locked: The packages in uv.lock, with their edges.
        skip: Names whose lines are left out: the project itself, and the floored packages,
            whose lines are security floor lines rather than the project's own dependencies.

    Returns:
        Each package reached and the names of the lines that reach it, sorted. A line does not
        count as pulling in its own package.
    """
    nodes = _by_name(locked)
    found: dict[NormalizedName, set[NormalizedName]] = {}
    for line in roots:
        if line.name in skip:
            continue
        start = Edge(line.name, extras=tuple(sorted(line.requirement.extras)))
        for reached in _walk(nodes, start, markers=True) - {line.name}:
            found.setdefault(reached, set()).add(line.name)
    return {name: tuple(sorted(lines)) for name, lines in found.items()}


def safe_floor_of(lines: Iterable[DependencyLine]) -> str | None:
    """Return the version a package's security floor lines start at, for the record.

    Args:
        lines: The package's floor lines.

    Returns:
        The version text of the line's ``>=`` part. When the lines differ, the lowest, because
        that is the floor every install gets. ``None`` when no line has a ``>=`` part. A ``>=``
        part always holds a valid version: ``packaging`` refuses it otherwise.
    """
    floors: list[str] = []
    for line in lines:
        starts = [s.version for s in line.requirement.specifier if s.operator == ">="]
        if starts:
            floors.append(max(starts, key=Version))
    return min(floors, key=Version, default=None)


def floor_targets(
    name: NormalizedName,
    reach: Mapping[Location, set[NormalizedName]],
    includes: Mapping[Location, Collection[Location]],
) -> tuple[Location, ...]:
    """Return the dependency lists a new floor for a package goes in.

    Args:
        name: The package name, normalized.
        reach: From :func:`unconditional_reach`.
        includes: From :func:`~audit_dependencies.project.included_lists`.

    Returns:
        ``[project] dependencies`` alone when it reaches the package; else every extra that
        reaches it; else every dependency group that reaches it; else nothing. A chosen list
        that includes another chosen list is left out, because the floor line in the included
        list is installed with it.
    """
    reaching = [location for location, names in reach.items() if name in names]
    if DEPENDENCIES in reaching:
        return (DEPENDENCIES,)
    chosen = [loc for loc in reaching if _under(loc, OPTIONAL_DEPENDENCIES)] or [
        loc for loc in reaching if _under(loc, DEPENDENCY_GROUPS)
    ]
    return tuple(loc for loc in chosen if not _includes_another(loc, chosen, includes))


def missing_floor_lists(
    name: NormalizedName,
    lines: Sequence[DependencyLine],
    locked: Sequence[LockedPackage],
    includes: Mapping[Location, Collection[Location]],
    own_name: NormalizedName,
) -> tuple[Location, ...]:
    """Return the dependency lists that need a floor line for a floored package and have none.

    Args:
        name: The floored package, normalized.
        lines: Every dependency line in pyproject.toml, floor lines included.
        locked: The packages in uv.lock, with their edges.
        includes: From :func:`~audit_dependencies.project.included_lists`.
        own_name: The project's normalized name.

    Returns:
        The lists :func:`floor_targets` picks, without those that a floor line already covers: a
        line in the list itself, in a list it includes, or in ``[project] dependencies``, which
        every install gets. The package's own floor lines do not count as installing it.
    """
    covered = {line.location for line in lines if line.name == name}
    if DEPENDENCIES in covered:
        return ()
    reach = unconditional_reach([line for line in lines if line.name != name], locked, own_name)
    return tuple(
        location
        for location in floor_targets(name, reach, includes)
        if covered.isdisjoint({location, *_installed_with(location, includes)})
    )


def parents_of(
    name: NormalizedName, locked: Iterable[LockedPackage], own_name: NormalizedName
) -> list[LockedPackage]:
    """Return the locked packages, other than the project, that depend on a package.

    Args:
        name: The package name, normalized.
        locked: The packages in uv.lock, with their edges.
        own_name: The project's normalized name.

    Returns:
        The packages whose edges, including their extras' edges, name *name*.
    """
    return [
        package
        for package in locked
        if package.name != own_name and any(edge.name == name for edge in package.all_edges())
    ]


def check_floor(
    name: NormalizedName,
    parents: Sequence[Parent],
    releases: Sequence[Release],
    vulnerable: Iterable[Release],
    requires: RequiresLookup,
) -> FloorCheck:
    """Decide whether a package needs a security floor.

    Parents from PyPI are checked first, so a rule that allows a vulnerable version is named in
    preference to a rule that cannot be read. The check stops at the first rule that allows a
    vulnerable version.

    Args:
        name: The package, normalized.
        parents: The packages that depend on it.
        releases: Every release of the package.
        vulnerable: Its releases that have an active advisory.
        requires: Returns a parent version's ``Requires-Dist`` strings, or ``None`` when PyPI
            lists none.

    Returns:
        The decision.

    Raises:
        AuditError: *requires* failed.
    """
    if not parents:
        return FloorCheck(False, f"nothing other than this project depends on {name}")
    bad = {release.version for release in vulnerable}
    if not bad:
        return FloorCheck(False, f"no release of {name} has a known advisory")
    unknown: str | None = None
    for parent in sorted(parents, key=lambda p: (not p.from_pypi, p.name)):
        cannot_read = f"cannot read the {name} rule of {parent.name}"
        if not parent.from_pypi:
            unknown = unknown or f"{cannot_read}, because it does not come from PyPI"
            continue
        for version in parent.versions:
            rules = requires(parent.name, version)
            if rules is None:
                unknown = unknown or (
                    f"{cannot_read} {version}, because PyPI lists no dependency data for it"
                )
                continue
            for specifier in _rules_for(name, rules):
                if specifier is None:
                    unknown = unknown or (
                        f"{cannot_read} {version}, because it is not a valid requirement"
                    )
                    continue
                allowed = tuple(
                    r for r in allowed_releases(specifier, releases) if r.version in bad
                )
                if allowed:
                    listed = _listed([r.text for r in allowed])
                    reason = f"{parent.name} {version} allows {name} {listed}"
                    return FloorCheck(True, reason, allowed)
    if unknown is not None:
        return FloorCheck(True, unknown)
    names = ", ".join(sorted({parent.name for parent in parents}))
    return FloorCheck(
        False, f"every package that depends on {name} excludes its vulnerable versions ({names})"
    )


def _includes_another(
    location: Location,
    chosen: Collection[Location],
    includes: Mapping[Location, Collection[Location]],
) -> bool:
    """Tell whether a list includes another chosen list that does not include it back.

    Lists that include each other are both kept, so a cycle never leaves no list chosen.

    Args:
        location: The list's TOML keys.
        chosen: The lists chosen for the floor.
        includes: Each list and the lists it includes directly.

    Returns:
        ``True`` when the floor line can be left out of *location*.
    """
    inside = _installed_with(location, includes)
    return any(
        other != location and other in inside and location not in _installed_with(other, includes)
        for other in chosen
    )


def _installed_with(
    location: Location, includes: Mapping[Location, Collection[Location]]
) -> set[Location]:
    """Return every list that a list includes, directly or through other lists.

    Args:
        location: The list's TOML keys.
        includes: Each list and the lists it includes directly.

    Returns:
        The included lists' TOML keys.
    """
    found: set[Location] = set()
    work = list(includes.get(location, ()))
    while work:
        current = work.pop()
        if current not in found:
            found.add(current)
            work += includes.get(current, ())
    return found


def _under(location: Location, prefix: Location) -> bool:
    """Tell whether a dependency list's TOML keys start with *prefix*.

    Args:
        location: The list's TOML keys.
        prefix: The keys of a table of lists, such as ``("dependency-groups",)``.

    Returns:
        ``True`` when the list is in that table.
    """
    return location[: len(prefix)] == prefix


def _by_name(locked: Iterable[LockedPackage]) -> dict[NormalizedName, list[LockedPackage]]:
    """Group the locked packages by name.

    Args:
        locked: The packages in uv.lock.

    Returns:
        Each name and its entries: more than one when it is locked at several versions.
    """
    nodes: dict[NormalizedName, list[LockedPackage]] = {}
    for package in locked:
        nodes.setdefault(package.name, []).append(package)
    return nodes


def _walk(
    nodes: Mapping[NormalizedName, list[LockedPackage]], start: Edge, *, markers: bool = False
) -> set[NormalizedName]:
    """Return the packages reached from one edge.

    Args:
        nodes: The locked packages, by name.
        start: The edge to start from.
        markers: Follow edges that have a marker too. By default only edges with no marker
            are followed.

    Returns:
        The names of the packages reached, including the first one.
    """
    found: set[NormalizedName] = set()
    done: set[tuple[NormalizedName, str | None, str | None]] = set()
    work = [start]
    while work:
        edge = work.pop()
        candidates = nodes.get(edge.name, [])
        for node in candidates:
            if edge.version is not None and node.version != edge.version:
                continue
            found.add(node.name)
            optional = dict(node.optional)
            for part in (None, *edge.extras):
                key = (node.name, node.version, part)
                if key in done:
                    continue
                done.add(key)
                edges = node.dependencies if part is None else optional.get(part, ())
                work += [e for e in edges if markers or e.marker is None]
    return found


def _rules_for(name: NormalizedName, rules: Iterable[str]) -> list[SpecifierSet | None]:
    """Return the version rules that requirement strings set for one package.

    Args:
        name: The package name, normalized.
        rules: ``Requires-Dist`` strings.

    Returns:
        One entry per string about *name*: its rule, or ``None`` when the string names the
        package but is not a valid requirement.
    """
    found: list[SpecifierSet | None] = []
    for text in rules:
        try:
            requirement = Requirement(text)
        except InvalidRequirement:
            match = _NAME.match(text)
            if match is not None and canonicalize_name(match[1]) == name:
                found.append(None)
            continue
        if canonicalize_name(requirement.name) == name:
            found.append(requirement.specifier)
    return found


def _listed(versions: Sequence[str]) -> str:
    """List a few versions, and say how many more there are.

    Args:
        versions: Version texts.

    Returns:
        Such as ``2.4.0, 2.5.0`` or ``1.0, 1.1, 1.2 and 4 more``.
    """
    shown = ", ".join(versions[:LISTED_VERSIONS])
    rest = len(versions) - LISTED_VERSIONS
    return f"{shown} and {rest} more" if rest > 0 else shown

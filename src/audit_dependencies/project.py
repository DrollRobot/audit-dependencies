"""Find the project, and read its pyproject.toml and uv.lock.

From pyproject.toml it reads the dependency lines and the security floor record. From uv.lock
it reads the packages and their dependency edges.

A package is checked only when uv.lock records it as coming from PyPI. Packages from git, a URL,
a local path, a workspace or another index are reported as "not checked". This keeps private
package names from being sent to pypi.org or api.osv.dev.

The security floor record is ``[tool.audit-dependencies.transitive]``. Each key is a normalized
package name, and each value is a table such as
``{ safe-floor = "2.8.0", used-by = ["requests"] }``. Every dependency line for a recorded
package is a security floor line: a floor this command added for a transitive dependency, which
it removes once no longer needed.
"""

from __future__ import annotations

import tomllib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import NormalizedName, canonicalize_name

from audit_dependencies.errors import ProjectError

PYPROJECT = "pyproject.toml"
LOCKFILE = "uv.lock"
PYPI_REGISTRY = "https://pypi.org/simple"

DEPENDENCIES = ("project", "dependencies")
OPTIONAL_DEPENDENCIES = ("project", "optional-dependencies")
DEPENDENCY_GROUPS = ("dependency-groups",)
FLOORS = ("tool", "audit-dependencies", "transitive")
SAFE_FLOOR = "safe-floor"
USED_BY = "used-by"
FLOORS_NEXT_STEP = (
    f"Make [{'.'.join(FLOORS)}] a table that maps each normalized package name to an inline "
    f'table such as {{ {SAFE_FLOOR} = "2.8.0", {USED_BY} = ["requests"] }}, then run this '
    "command again."
)


@dataclass(frozen=True)
class FloorRecord:
    """One entry of the security floor record. Both fields are for people.

    The command keeps them up to date on each --fix run, but never decides anything from them.

    Attributes:
        safe_floor: The version the package's security floor lines start at, or ``None`` when
            no line has a ``>=`` floor.
        used_by: The names of the project's own dependencies that pull the package in.
    """

    safe_floor: str | None
    used_by: tuple[str, ...]


@dataclass(frozen=True)
class DependencyLine:
    """One dependency string in pyproject.toml, and where it is.

    Attributes:
        location: The TOML keys of the array that holds the string, such as
            ``("dependency-groups", "test")``.
        index: The string's position in that array.
        text: The string as written.
        requirement: The string, parsed.
    """

    location: tuple[str, ...]
    index: int
    text: str
    requirement: Requirement

    @property
    def name(self) -> NormalizedName:
        """Return the package name, normalized per PEP 503."""
        return canonicalize_name(self.requirement.name)

    @property
    def where(self) -> str:
        """Return the array's TOML keys joined with dots, such as ``dependency-groups.test``."""
        return dotted(self.location)


@dataclass(frozen=True)
class Skipped:
    """A dependency line or locked package the audit does not check, and why.

    Attributes:
        subject: The dependency line, or ``<name> <version>`` for a locked package.
        where: Where it is: TOML keys for a line, ``uv.lock`` for a package.
        reason: Why it is not checked.
        name: The package name, normalized, when it is known.
    """

    subject: str
    where: str
    reason: str
    name: NormalizedName | None = None


@dataclass(frozen=True)
class Edge:
    """One dependency of a locked package, as uv.lock records it.

    Attributes:
        name: The package depended on, normalized.
        version: The version depended on, when uv.lock names one. uv names it when the lock
            holds more than one version of that package.
        marker: The condition under which the dependency applies, or ``None`` for always.
        extras: The extras of the package depended on that this dependency turns on.
    """

    name: NormalizedName
    version: str | None = None
    marker: str | None = None
    extras: tuple[str, ...] = ()


@dataclass(frozen=True)
class LockedPackage:
    """One package entry in uv.lock.

    Attributes:
        name: The package name, normalized.
        version: The locked version, or ``None`` when uv.lock records none.
        source: The entry's source, such as ``registry = https://pypi.org/simple``.
        from_pypi: The entry comes from the PyPI registry.
        dependencies: The packages it always depends on.
        optional: For each of its extras that the lock uses, the packages that extra adds.
    """

    name: NormalizedName
    version: str | None
    source: str
    from_pypi: bool
    dependencies: tuple[Edge, ...] = ()
    optional: tuple[tuple[str, tuple[Edge, ...]], ...] = ()

    def all_edges(self) -> tuple[Edge, ...]:
        """Return every dependency: the ones it always has and the ones its extras add."""
        return self.dependencies + tuple(e for _, edges in self.optional for e in edges)


def dotted(location: Sequence[str]) -> str:
    """Join TOML keys with dots.

    Args:
        location: TOML keys, outermost first.

    Returns:
        The keys joined with ``.``.
    """
    return ".".join(location)


def find_project(start: Path) -> Path:
    """Return the nearest folder at or above *start* that holds a pyproject.toml.

    Args:
        start: The folder to start from.

    Returns:
        The project folder.

    Raises:
        ProjectError: No folder at or above *start* holds a pyproject.toml.
    """
    for folder in (start, *start.parents):
        if (folder / PYPROJECT).is_file():
            return folder
    raise ProjectError(
        f"No {PYPROJECT} in {start} or any folder above it",
        next_step="Run this command inside a project folder, or give the project folder as PATH.",
    )


def read_toml(path: Path) -> dict[str, Any]:
    """Read and parse a TOML file.

    Args:
        path: The file.

    Returns:
        The parsed data.

    Raises:
        ProjectError: The file cannot be read, or is not valid TOML.
    """
    try:
        with path.open("rb") as file:
            return tomllib.load(file)
    except OSError as error:
        raise ProjectError(f"Cannot read {path}: {error}") from error
    except tomllib.TOMLDecodeError as error:
        raise ProjectError(f"{path} is not valid TOML: {error}") from error


def project_name(data: dict[str, Any]) -> NormalizedName:
    """Return the project's name from pyproject.toml, normalized.

    Args:
        data: The parsed pyproject.toml.

    Returns:
        The ``[project] name`` value, normalized per PEP 503.

    Raises:
        ProjectError: There is no ``[project] name``, or the dependencies are listed in
            ``[project] dynamic``. Dynamic dependencies come from the build backend, so this
            command cannot read them.
    """
    project = data.get("project")
    if not isinstance(project, dict) or not isinstance(project.get("name"), str):
        raise ProjectError(f"{PYPROJECT} has no [project] name")
    dynamic = project.get("dynamic", [])
    for field in ("dependencies", "optional-dependencies"):
        if isinstance(dynamic, list) and field in dynamic:
            raise ProjectError(
                f"{PYPROJECT} lists {field} in [project] dynamic. The build backend makes "
                "that list, so this command cannot read it.",
                next_step=(
                    "Audit this project with `uv audit --locked` instead. It checks only the "
                    "locked versions, not every version each dependency line allows."
                ),
            )
    return canonicalize_name(project["name"])


def dependency_lines(
    data: dict[str, Any], own_name: NormalizedName
) -> tuple[list[DependencyLine], list[Skipped]]:
    """Read every direct dependency line from pyproject.toml.

    Reads ``[project] dependencies``, every extra in ``[project.optional-dependencies]``, and
    every group in ``[dependency-groups]``. ``{include-group = ...}`` entries are left out,
    because the included group is read on its own.

    Args:
        data: The parsed pyproject.toml.
        own_name: The project's normalized name.

    Returns:
        The lines to check, and the lines that are not checked: lines that name the project
        itself, and lines with a URL.

    Raises:
        ProjectError: A table or array has the wrong type, or a line cannot be parsed.
    """
    lines: list[DependencyLine] = []
    skipped: list[Skipped] = []
    for line in all_dependency_lines(data):
        if line.name == own_name:
            skipped.append(Skipped(line.text, line.where, "names the project itself", line.name))
        elif line.requirement.url:
            skipped.append(Skipped(line.text, line.where, "has a URL, not a PyPI version"))
        else:
            lines.append(line)
    return lines, skipped


def all_dependency_lines(data: dict[str, Any]) -> list[DependencyLine]:
    """Read every dependency string in pyproject.toml, including URL lines and self-references.

    ``{include-group = ...}`` entries are left out, because the included group is read on its
    own.

    Args:
        data: The parsed pyproject.toml.

    Returns:
        The lines, in file order.

    Raises:
        ProjectError: A table or array has the wrong type, or a line cannot be parsed.
    """
    lines: list[DependencyLine] = []
    for location, entries in _dependency_arrays(data):
        for index, entry in enumerate(entries):
            if location[0] == "dependency-groups" and isinstance(entry, dict):
                if set(entry) == {"include-group"}:
                    continue
                raise ProjectError(f"{dotted(location)}[{index}] is a table uv does not support")
            lines.append(parse_line(location, index, entry))
    return lines


def included_lists(
    data: dict[str, Any], own_name: NormalizedName
) -> dict[tuple[str, ...], set[tuple[str, ...]]]:
    """Return, for each dependency list, the other lists that are installed every time it is.

    Two kinds of entry include another list:

    - ``{include-group = "<group>"}`` in a dependency group includes that group.
    - A line that names the project itself and has no marker includes ``[project]
      dependencies``, and each extra the line names. A line with a marker includes them only
      under that condition, so it is left out.

    Group and extra names are compared normalized, as uv compares them. A name that matches no
    list is left out, because uv refuses such a project.

    Args:
        data: The parsed pyproject.toml.
        own_name: The project's normalized name.

    Returns:
        Each list's TOML keys, and the keys of the lists it includes directly. A list that
        includes nothing is left out.

    Raises:
        ProjectError: A table or array has the wrong type, or a line cannot be parsed.
    """
    arrays = _dependency_arrays(data)
    groups = {canonicalize_name(loc[-1]): loc for loc, _ in arrays if loc[:-1] == DEPENDENCY_GROUPS}
    extras = {
        canonicalize_name(loc[-1]): loc for loc, _ in arrays if loc[:-1] == OPTIONAL_DEPENDENCIES
    }
    includes: dict[tuple[str, ...], set[tuple[str, ...]]] = {}
    for line in all_dependency_lines(data):
        if line.name != own_name or line.requirement.marker is not None:
            continue
        found = includes.setdefault(line.location, set())
        found.add(DEPENDENCIES)
        for extra in line.requirement.extras:
            named = extras.get(canonicalize_name(extra))
            if named is not None:
                found.add(named)
    for location, entries in arrays:
        if location[:-1] != DEPENDENCY_GROUPS:
            continue
        for entry in entries:
            if isinstance(entry, dict) and isinstance(entry.get("include-group"), str):
                group = groups.get(canonicalize_name(entry["include-group"]))
                if group is not None:
                    includes.setdefault(location, set()).add(group)
    return includes


def _dependency_arrays(data: dict[str, Any]) -> list[tuple[tuple[str, ...], list[Any]]]:
    """Return every array of direct dependency strings in pyproject.toml.

    Args:
        data: The parsed pyproject.toml.

    Returns:
        ``(TOML keys, array)`` for ``[project] dependencies``, each extra, and each group.

    Raises:
        ProjectError: A table or array has the wrong type.
    """
    arrays: list[tuple[tuple[str, ...], Any]] = []
    project = data.get("project", {})
    if not isinstance(project, dict):
        raise ProjectError("[project] is not a table")
    if "dependencies" in project:
        arrays.append((DEPENDENCIES, project["dependencies"]))
    for keys, table in (
        (OPTIONAL_DEPENDENCIES, project.get("optional-dependencies", {})),
        (DEPENDENCY_GROUPS, data.get("dependency-groups", {})),
    ):
        if not isinstance(table, dict):
            raise ProjectError(f"{dotted(keys)} is not a table")
        arrays += [((*keys, name), entries) for name, entries in table.items()]
    for location, entries in arrays:
        if not isinstance(entries, list):
            raise ProjectError(f"{dotted(location)} is not a list")
    return arrays


def read_floors(data: dict[str, Any]) -> dict[NormalizedName, FloorRecord]:
    """Read the security floor record, ``[tool.audit-dependencies.transitive]``.

    Each entry looks like ``urllib3 = { safe-floor = "2.8.0", used-by = ["requests"] }``.
    Both keys may be left out.

    Args:
        data: The parsed pyproject.toml.

    Returns:
        Each recorded package and its entry, in file order. An empty mapping when the table
        does not exist.

    Raises:
        ProjectError: A table has the wrong type, a key is not a normalized package name, or a
            value is not a table holding only ``safe-floor`` (a string) and ``used-by`` (a list
            of strings).
    """
    node: Any = data
    for depth, key in enumerate(FLOORS):
        node = node.get(key, {})
        if not isinstance(node, dict):
            raise ProjectError(
                f"{dotted(FLOORS[: depth + 1])} in {PYPROJECT} is not a table",
                next_step=FLOORS_NEXT_STEP,
            )
    floors: dict[NormalizedName, FloorRecord] = {}
    for name, entry in node.items():
        where = f"{dotted(FLOORS)}.{name}"
        if canonicalize_name(name) != name:
            raise ProjectError(
                f"{where}: {name!r} is not a normalized package name. Write it as "
                f"{canonicalize_name(name)!r}.",
                next_step=FLOORS_NEXT_STEP,
            )
        if not isinstance(entry, dict):
            raise ProjectError(f"{where} in {PYPROJECT} is not a table", next_step=FLOORS_NEXT_STEP)
        if unknown := sorted(set(entry) - {SAFE_FLOOR, USED_BY}):
            raise ProjectError(
                f"{where} in {PYPROJECT} has keys other than {SAFE_FLOOR} and {USED_BY}: "
                + ", ".join(unknown),
                next_step=FLOORS_NEXT_STEP,
            )
        safe_floor = entry.get(SAFE_FLOOR)
        if safe_floor is not None and not isinstance(safe_floor, str):
            raise ProjectError(
                f'{where}.{SAFE_FLOOR} in {PYPROJECT} is not a string such as "2.8.0"',
                next_step=FLOORS_NEXT_STEP,
            )
        used_by = entry.get(USED_BY, [])
        if not isinstance(used_by, list) or not all(isinstance(u, str) for u in used_by):
            raise ProjectError(
                f"{where}.{USED_BY} in {PYPROJECT} is not a list of package names",
                next_step=FLOORS_NEXT_STEP,
            )
        floors[canonicalize_name(name)] = FloorRecord(safe_floor, tuple(used_by))
    return floors


def parse_line(location: tuple[str, ...], index: int, entry: object) -> DependencyLine:
    """Parse one dependency string.

    Args:
        location: The TOML keys of the array that holds it.
        index: Its position in the array.
        entry: The array element.

    Returns:
        The parsed line.

    Raises:
        ProjectError: The element is not a string, or not a valid requirement.
    """
    where = f"{dotted(location)}[{index}]"
    if not isinstance(entry, str):
        raise ProjectError(f"{where} is not a string")
    try:
        requirement = Requirement(entry)
    except InvalidRequirement as error:
        raise ProjectError(f"{where} is not a valid requirement: {entry!r}: {error}") from error
    return DependencyLine(location, index, entry, requirement)


def read_lock(path: Path) -> list[LockedPackage]:
    """Read every package entry from uv.lock.

    Args:
        path: The uv.lock file.

    Returns:
        The entries, in file order.

    Raises:
        ProjectError: The file cannot be read or parsed, or an entry has the wrong form.
    """
    data = read_toml(path)
    entries = data.get("package", [])
    if not isinstance(entries, list):
        raise ProjectError(f"{path}: 'package' is not a list")
    packages: list[LockedPackage] = []
    for number, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
            raise ProjectError(f"{path}: package entry {number} has no name")
        version = entry.get("version")
        if version is not None and not isinstance(version, str):
            raise ProjectError(f"{path}: package {entry['name']} has a version that is not text")
        source = entry.get("source", {})
        if not isinstance(source, dict):
            raise ProjectError(f"{path}: package {entry['name']} has a source that is not a table")
        from_pypi = source.get("registry") == PYPI_REGISTRY
        if from_pypi and version is None:
            raise ProjectError(f"{path}: package {entry['name']} from PyPI has no version")
        described = ", ".join(f"{key} = {value}" for key, value in source.items()) or "none"
        where = f"{path}: package {entry['name']}"
        optional = entry.get("optional-dependencies", {})
        if not isinstance(optional, dict):
            raise ProjectError(f"{where}: 'optional-dependencies' is not a table")
        packages.append(
            LockedPackage(
                canonicalize_name(entry["name"]),
                version,
                described,
                from_pypi,
                _edges(where, "dependencies", entry.get("dependencies", [])),
                tuple(
                    (extra, _edges(where, f"optional-dependencies.{extra}", edges))
                    for extra, edges in optional.items()
                ),
            )
        )
    return packages


def _edges(where: str, key: str, entries: object) -> tuple[Edge, ...]:
    """Read one list of dependency edges from a uv.lock package entry.

    Args:
        where: Names the package entry in error messages.
        key: The key that holds the list, for error messages.
        entries: The list.

    Returns:
        The edges, in file order.

    Raises:
        ProjectError: The list or an edge has the wrong form.
    """
    if not isinstance(entries, list):
        raise ProjectError(f"{where}: '{key}' is not a list")
    edges: list[Edge] = []
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
            raise ProjectError(f"{where}: an entry in '{key}' has no name")
        version, marker = entry.get("version"), entry.get("marker")
        extras = entry.get("extra", [])
        if version is not None and not isinstance(version, str):
            raise ProjectError(f"{where}: an entry in '{key}' has a version that is not text")
        if marker is not None and not isinstance(marker, str):
            raise ProjectError(f"{where}: an entry in '{key}' has a marker that is not text")
        if not isinstance(extras, list) or not all(isinstance(e, str) for e in extras):
            raise ProjectError(f"{where}: an entry in '{key}' has extras that are not a list")
        edges.append(Edge(canonicalize_name(entry["name"]), version, marker, tuple(extras)))
    return tuple(edges)


def split_by_source(
    lines: Iterable[DependencyLine], locked: Sequence[LockedPackage]
) -> tuple[list[DependencyLine], list[Skipped]]:
    """Keep the direct dependency lines whose package uv.lock records as coming from PyPI.

    Args:
        lines: The direct dependency lines.
        locked: The packages in uv.lock.

    Returns:
        The lines to check, and the lines that are not checked, with the reason.
    """
    by_name: dict[NormalizedName, list[LockedPackage]] = {}
    for package in locked:
        by_name.setdefault(package.name, []).append(package)
    kept: list[DependencyLine] = []
    skipped: list[Skipped] = []
    for line in lines:
        entries = by_name.get(line.name, [])
        if not entries:
            skipped.append(Skipped(line.text, line.where, f"not in {LOCKFILE}", line.name))
        elif not all(entry.from_pypi for entry in entries):
            source = next(entry.source for entry in entries if not entry.from_pypi)
            skipped.append(
                Skipped(line.text, line.where, f"not from PyPI in {LOCKFILE} ({source})", line.name)
            )
        else:
            kept.append(line)
    return kept, skipped


def transitive_packages(
    locked: Sequence[LockedPackage],
    direct_names: Iterable[NormalizedName],
    own_name: NormalizedName,
) -> tuple[list[LockedPackage], list[Skipped]]:
    """Return the locked packages that are neither the project nor a direct dependency.

    A package locked at more than one version (for different Python versions or platforms)
    appears once per version.

    Args:
        locked: The packages in uv.lock.
        direct_names: The normalized names of every direct dependency.
        own_name: The project's normalized name.

    Returns:
        The packages to check, and the packages that are not checked because they do not come
        from PyPI.
    """
    direct = set(direct_names)
    kept: list[LockedPackage] = []
    skipped: list[Skipped] = []
    seen: set[tuple[NormalizedName, str | None]] = set()
    for package in locked:
        key = (package.name, package.version)
        if package.name == own_name or package.name in direct or key in seen:
            continue
        seen.add(key)
        if package.from_pypi:
            kept.append(package)
        else:
            subject = f"{package.name} {package.version or ''}".strip()
            skipped.append(
                Skipped(subject, LOCKFILE, f"not from PyPI ({package.source})", package.name)
            )
    return kept, skipped

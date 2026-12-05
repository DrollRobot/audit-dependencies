"""Decide which allowed versions are vulnerable, what the new floor is, and what is held back.

No range math: each allowed version is checked on its own, and the floor comes from those
answers. ``packaging`` decides which versions a rule allows, so gaps (``!=25.3.1``), wildcards
(``!=25.*``) and several conditions on one line are handled the way pip handles them.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

from packaging.specifiers import SpecifierSet
from packaging.version import Version

from audit_dependencies.osv import Advisory, Query
from audit_dependencies.project import DependencyLine
from audit_dependencies.pypi import Release, Releases


@dataclass(frozen=True)
class Vulnerable:
    """One allowed version that has advisories.

    Attributes:
        release: The version.
        advisories: The IDs of the advisories that apply to it, sorted.
    """

    release: Release
    advisories: tuple[str, ...]


@dataclass(frozen=True)
class LineAudit:
    """The result of checking one direct dependency line.

    Attributes:
        line: The line.
        allowed: Every version the line allows, oldest first.
        vulnerable: The allowed versions that have advisories, oldest first.
        floor: The new floor, or ``None`` when the line is clean or no version qualifies.
        newest: The newest release the line's pre-release policy counts, yanked ones left out.
        newest_allowed: The newest allowed release, yanked ones left out.
    """

    line: DependencyLine
    allowed: tuple[Release, ...]
    vulnerable: tuple[Vulnerable, ...]
    floor: Release | None
    newest: Release | None
    newest_allowed: Release | None

    @property
    def advisories(self) -> tuple[str, ...]:
        """Return the IDs of every advisory that applies to an allowed version, sorted."""
        return tuple(sorted({i for v in self.vulnerable for i in v.advisories}))

    @property
    def held_back(self) -> bool:
        """Return whether the newest release is above every version the line allows."""
        if self.newest is None:
            return False
        return self.newest_allowed is None or self.newest.version > self.newest_allowed.version


def allowed_releases(specifier: SpecifierSet, releases: Iterable[Release]) -> tuple[Release, ...]:
    """Return the releases a rule allows.

    Uses the default pre-release policy of ``SpecifierSet.filter``: pre-releases count only
    when the rule names one, or when no final release matches. This is what pip and uv
    install.

    Args:
        specifier: The rule.
        releases: The releases to choose from.

    Returns:
        The allowed releases, in the order given.
    """
    candidates = list(releases)
    allowed = set(specifier.filter([release.version for release in candidates]))
    return tuple(release for release in candidates if release.version in allowed)


def audit_line(
    line: DependencyLine, releases: Releases, found: Mapping[Query, frozenset[str]]
) -> LineAudit:
    """Check one direct dependency line.

    Args:
        line: The line.
        releases: Every release of the line's package.
        found: The advisory IDs for every allowed version, withdrawn ones removed.

    Returns:
        The result.
    """
    allowed = allowed_releases(line.requirement.specifier, releases.releases)
    vulnerable = tuple(
        Vulnerable(release, tuple(sorted(ids)))
        for release in allowed
        if (ids := found[Query(line.name, release.text)])
    )
    floor = find_floor(allowed, {v.release.version for v in vulnerable}) if vulnerable else None
    newest = newest_release(line.requirement.specifier, releases.releases, allowed)
    newest_allowed = max(
        (r for r in allowed if not r.yanked), key=lambda r: r.version, default=None
    )
    return LineAudit(line, allowed, vulnerable, floor, newest, newest_allowed)


def find_floor(allowed: Sequence[Release], vulnerable: set[Version]) -> Release | None:
    """Return the lowest allowed release above every vulnerable one that is not vulnerable.

    A release that is not yanked is chosen when there is one.

    Args:
        allowed: The allowed releases.
        vulnerable: The versions that have advisories.

    Returns:
        The new floor, or ``None`` when no release qualifies.
    """
    if not vulnerable:
        return None
    highest = max(vulnerable)
    return _lowest_preferring_unyanked(
        r for r in allowed if r.version > highest and r.version not in vulnerable
    )


def security_floor(
    releases: Sequence[Release], vulnerable: set[Version], with_pre: bool
) -> Release | None:
    """Return the release a new security floor line starts at.

    It is the lowest release above every vulnerable one that is not vulnerable, as for a direct
    line. Pre-releases count only when *with_pre* is true: a floor line that names a
    pre-release lets pip and uv install pre-releases, and pip and uv skip pre-releases
    otherwise, so a vulnerable one does not need to be excluded.

    Args:
        releases: Every release of the package.
        vulnerable: The versions that have advisories.
        with_pre: Count pre-releases, because the locked version is one.

    Returns:
        The release, or ``None`` when no release qualifies.
    """
    counted = [r for r in releases if with_pre or not r.version.is_prerelease]
    return find_floor(counted, {v for v in vulnerable if with_pre or not v.is_prerelease})


def transitive_floor(
    locked: Version, releases: Sequence[Release], vulnerable: set[Version]
) -> Release | None:
    """Return the lowest release above a locked version that has no advisory.

    Pre-releases count only when the locked version is a pre-release. A release that is not
    yanked is chosen when there is one.

    Args:
        locked: The locked version.
        releases: Every release of the package.
        vulnerable: The versions above *locked* that have advisories.

    Returns:
        The new floor, or ``None`` when no newer release is free of advisories.
    """
    return _lowest_preferring_unyanked(
        r
        for r in releases
        if r.version > locked
        and r.version not in vulnerable
        and (locked.is_prerelease or not r.version.is_prerelease)
    )


def newest_release(
    specifier: SpecifierSet, releases: Sequence[Release], allowed: Sequence[Release]
) -> Release | None:
    """Return the newest release the line's pre-release policy counts, yanked ones left out.

    Pre-releases count when the rule names one, or when the rule allows only pre-releases.

    Args:
        specifier: The line's rule.
        releases: Every release of the package.
        allowed: The releases the rule allows.

    Returns:
        The newest release, or ``None`` when none counts.
    """
    with_pre = bool(specifier.prereleases) or any(r.version.is_prerelease for r in allowed)
    candidates = [r for r in releases if not r.yanked and (with_pre or not r.version.is_prerelease)]
    return max(candidates, key=lambda r: r.version, default=None)


def distinct_advisories(ids: Iterable[str], advisories: Mapping[str, Advisory]) -> list[str]:
    """Drop IDs that are aliases of an ID already kept.

    OSV often returns two records for one issue, such as a GHSA and a PYSEC record that name
    each other as aliases. The report shows one of them.

    Args:
        ids: Advisory IDs.
        advisories: The details of each ID.

    Returns:
        The kept IDs, sorted.
    """
    kept: list[str] = []
    covered: set[str] = set()
    for advisory_id in sorted(set(ids)):
        if advisory_id in covered:
            continue
        kept.append(advisory_id)
        covered.add(advisory_id)
        advisory = advisories.get(advisory_id)
        if advisory is not None:
            covered.update(advisory.aliases)
    return kept


def _lowest_preferring_unyanked(candidates: Iterable[Release]) -> Release | None:
    """Return the lowest release that is not yanked, else the lowest release.

    Args:
        candidates: The releases to choose from.

    Returns:
        The chosen release, or ``None`` when there are none.
    """
    ordered = sorted(candidates, key=lambda r: r.version)
    return next((r for r in ordered if not r.yanked), ordered[0] if ordered else None)

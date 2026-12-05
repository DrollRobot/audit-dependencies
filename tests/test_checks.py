"""Tests for finding allowed and vulnerable versions, new floors, and held-back lines."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

import pytest
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import Version

from audit_dependencies.checks import (
    LineAudit,
    allowed_releases,
    audit_line,
    distinct_advisories,
    find_floor,
    security_floor,
    transitive_floor,
)
from audit_dependencies.osv import Advisory, Query
from audit_dependencies.project import DependencyLine
from audit_dependencies.pypi import Release, Releases

pytestmark = pytest.mark.unit

NAME = canonicalize_name("keyring")


def releases(*texts: str, yanked: Sequence[str] = ()) -> tuple[Release, ...]:
    return tuple(Release(t, Version(t), t in yanked) for t in texts)


def text_of(release: Release | None) -> str | None:
    return release.text if release else None


def line(text: str) -> DependencyLine:
    return DependencyLine(("project", "dependencies"), 0, text, Requirement(text))


def audit(
    text: str,
    versions: Sequence[str],
    vulnerable: Mapping[str, Sequence[str]],
    yanked: Sequence[str] = (),
) -> LineAudit:
    every = releases(*versions, yanked=yanked)
    found = {Query(NAME, r.text): frozenset(vulnerable.get(r.text, ())) for r in every}
    return audit_line(line(text), Releases(NAME, every, ()), found)


# --- allowed_releases ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("rule", "versions", "expected"),
    [
        (">=25.0,<26,!=25.3.1", ["24.9", "25.0", "25.3.0", "25.3.1", "26.0"], ["25.0", "25.3.0"]),
        (">=24,!=25.*", ["24.0", "25.0", "25.9", "26.0"], ["24.0", "26.0"]),
        ("", ["1.0", "2.0", "3.0a1"], ["1.0", "2.0"]),
        (">=2.0a1", ["1.0", "2.0a1", "2.0"], ["2.0a1", "2.0"]),
        (">=1", ["2.0a1", "2.0b1"], ["2.0a1", "2.0b1"]),
        ("~=2.1", ["2.0", "2.1", "2.9", "3.0"], ["2.1", "2.9"]),
    ],
    ids=["several-conditions", "wildcard-gap", "no-rule", "named-pre", "only-pre", "compatible"],
)
def test_allowed_releases(rule: str, versions: list[str], expected: list[str]) -> None:
    allowed = allowed_releases(SpecifierSet(rule), releases(*versions))

    assert [r.text for r in allowed] == expected


# --- audit_line ---------------------------------------------------------------------------


def test_a_vulnerable_version_in_the_middle_of_the_range_is_found() -> None:
    result = audit("keyring>=25.0,<26", ["25.0", "25.3", "25.5", "25.7"], {"25.3": ["GHSA-k"]})

    assert [v.release.text for v in result.vulnerable] == ["25.3"]
    assert text_of(result.floor) == "25.5"
    assert result.advisories == ("GHSA-k",)


def test_a_clean_line_has_no_floor() -> None:
    result = audit("keyring>=25.0", ["25.0", "25.3"], {})

    assert result.vulnerable == ()
    assert result.floor is None


def test_versions_the_rule_excludes_are_not_findings() -> None:
    result = audit("keyring>=25.0,!=25.3", ["25.0", "25.3", "25.5"], {"25.3": ["GHSA-k"]})

    assert result.vulnerable == ()


# --- find_floor ---------------------------------------------------------------------------


def test_the_floor_is_above_every_vulnerable_version() -> None:
    allowed = releases("25.0", "25.3", "25.5", "25.6", "25.7")

    floor = find_floor(allowed, {Version("25.3"), Version("25.6")})

    assert text_of(floor) == "25.7"


def test_the_floor_prefers_a_release_that_is_not_yanked() -> None:
    allowed = releases("25.3", "25.4", "25.5", yanked=["25.4"])

    floor = find_floor(allowed, {Version("25.3")})

    assert text_of(floor) == "25.5"


def test_the_floor_may_be_yanked_when_every_candidate_is() -> None:
    allowed = releases("25.3", "25.4", yanked=["25.4"])

    floor = find_floor(allowed, {Version("25.3")})

    assert text_of(floor) == "25.4"


def test_there_is_no_floor_when_the_newest_allowed_version_is_vulnerable() -> None:
    assert find_floor(releases("25.0", "25.3"), {Version("25.3")}) is None


# --- held back ----------------------------------------------------------------------------


def test_a_release_above_the_upper_bound_is_held_back() -> None:
    result = audit("keyring<26", ["25.0", "25.7", "26.0"], {})

    assert result.held_back is True
    assert text_of(result.newest) == "26.0"
    assert text_of(result.newest_allowed) == "25.7"


@pytest.mark.parametrize(
    ("versions", "yanked"),
    [(["25.0", "26.0"], ["26.0"]), (["25.0", "26.0a1"], [])],
    ids=["yanked-newest", "pre-release-newest"],
)
def test_yanked_and_pre_releases_do_not_count_as_held_back(
    versions: list[str], yanked: list[str]
) -> None:
    result = audit("keyring<26", versions, {}, yanked)

    assert result.held_back is False


# --- security_floor -----------------------------------------------------------------------


def test_security_floor_is_above_every_vulnerable_release() -> None:
    every = releases("1.0", "1.1", "2.0", "2.1", "2.2")

    floor = security_floor(every, {Version("1.0"), Version("2.0")}, with_pre=False)

    assert text_of(floor) == "2.1"


def test_security_floor_ignores_pre_releases_unless_the_lock_has_one() -> None:
    every = releases("2.0", "2.1rc1", "2.1", "3.0a1")
    vulnerable = {Version("2.0"), Version("3.0a1")}

    assert text_of(security_floor(every, vulnerable, with_pre=False)) == "2.1"
    assert security_floor(every, vulnerable, with_pre=True) is None


def test_security_floor_is_none_when_the_newest_release_is_vulnerable() -> None:
    assert security_floor(releases("1.0", "2.0"), {Version("2.0")}, with_pre=False) is None


# --- transitive_floor ---------------------------------------------------------------------


def test_transitive_floor_is_the_lowest_newer_release_with_no_advisory() -> None:
    every = releases("2.4.0", "2.5.0", "2.5.1", "2.6.0", "2.7.0")

    floor = transitive_floor(Version("2.5.0"), every, {Version("2.5.1")})

    assert text_of(floor) == "2.6.0"


def test_transitive_floor_skips_pre_releases_unless_the_lock_has_one() -> None:
    every = releases("2.5.0", "3.0.0a1", "3.0.0")

    assert text_of(transitive_floor(Version("2.5.0"), every, set())) == "3.0.0"
    assert text_of(transitive_floor(Version("2.6.0a1"), every, set())) == "3.0.0a1"


def test_transitive_floor_is_none_when_every_newer_release_is_vulnerable() -> None:
    assert (
        transitive_floor(Version("2.5.0"), releases("2.5.0", "2.6.0"), {Version("2.6.0")}) is None
    )


# --- distinct_advisories ------------------------------------------------------------------


def test_distinct_advisories_drops_aliases_of_an_id_already_kept() -> None:
    advisories = {
        "GHSA-a": Advisory("GHSA-a", ("CVE-1", "PYSEC-a"), "", False, ()),
        "PYSEC-a": Advisory("PYSEC-a", ("GHSA-a",), "", False, ()),
        "PYSEC-b": Advisory("PYSEC-b", (), "", False, ()),
    }

    assert distinct_advisories(["PYSEC-a", "PYSEC-b", "GHSA-a"], advisories) == [
        "GHSA-a",
        "PYSEC-b",
    ]

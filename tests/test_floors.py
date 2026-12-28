"""Tests for deciding where a security floor goes, and whether a recorded one is still needed."""

from __future__ import annotations

import tomllib

import pytest
from packaging.utils import NormalizedName, canonicalize_name
from packaging.version import Version

from audit_dependencies.floors import (
    FloorCheck,
    Location,
    Parent,
    check_floor,
    floor_targets,
    missing_floor_lists,
    parents_of,
    pulled_in_by,
    safe_floor_of,
    unconditional_reach,
)
from audit_dependencies.project import (
    DEPENDENCIES,
    Edge,
    LockedPackage,
    all_dependency_lines,
)
from audit_dependencies.pypi import Release

pytestmark = pytest.mark.unit

OWN = canonicalize_name("demo")
EXTRA_CLI = ("project", "optional-dependencies", "cli")
EXTRA_WEB = ("project", "optional-dependencies", "web")
GROUP_DEV: Location = ("dependency-groups", "dev")
GROUP_SECRETS: Location = ("dependency-groups", "secrets")
GROUP_TEST: Location = ("dependency-groups", "test")
X = canonicalize_name("urllib3")
Includes = dict[Location, set[Location]]


def n(name: str) -> NormalizedName:
    return canonicalize_name(name)


def package(
    name: str,
    *edges: Edge,
    version: str = "1.0",
    from_pypi: bool = True,
    optional: tuple[tuple[str, tuple[Edge, ...]], ...] = (),
) -> LockedPackage:
    return LockedPackage(n(name), version, "registry", from_pypi, edges, optional)


def reach_of(pyproject: str, *locked: LockedPackage) -> dict[tuple[str, ...], set[NormalizedName]]:
    roots = all_dependency_lines(tomllib.loads(pyproject))
    return unconditional_reach(roots, [package("demo"), *locked], OWN)


def releases(*texts: str) -> list[Release]:
    return [Release(t, Version(t), False) for t in texts]


# --- unconditional_reach ------------------------------------------------------------------


def test_reach_follows_edges_with_no_marker() -> None:
    reach = reach_of(
        '[project]\nname = "demo"\ndependencies = ["requests>=2"]\n',
        package("requests", Edge(n("urllib3")), Edge(n("idna"))),
        package("urllib3"),
        package("idna"),
    )

    assert reach == {DEPENDENCIES: {"requests", "urllib3", "idna"}}


def test_reach_stops_at_an_edge_with_a_marker() -> None:
    reach = reach_of(
        '[project]\nname = "demo"\ndependencies = ["requests"]\n',
        package("requests", Edge(n("pysocks"), marker="sys_platform == 'win32'")),
        package("pysocks", Edge(n("urllib3"))),
        package("urllib3"),
    )

    assert reach == {DEPENDENCIES: {"requests"}}


def test_a_line_with_a_marker_reaches_nothing() -> None:
    reach = reach_of(
        '[project]\nname = "demo"\ndependencies = ["requests; python_version < \'3.12\'"]\n',
        package("requests", Edge(n("urllib3"))),
        package("urllib3"),
    )

    assert reach == {DEPENDENCIES: set()}


def test_extras_on_a_line_or_an_edge_follow_that_extra() -> None:
    socks = (("socks", (Edge(n("pysocks")),)),)
    reach = reach_of(
        '[project]\nname = "demo"\ndependencies = ["requests[socks]"]\n'
        '[project.optional-dependencies]\ncli = ["httpx"]\n',
        package("requests", optional=socks),
        package("httpx", Edge(n("requests"), extras=("socks",))),
        package("pysocks"),
    )

    assert reach[DEPENDENCIES] == {"requests", "pysocks"}
    assert reach[EXTRA_CLI] == {"httpx", "requests", "pysocks"}


def test_an_extra_no_edge_asks_for_is_not_followed() -> None:
    socks = (("socks", (Edge(n("pysocks")),)),)
    reach = reach_of(
        '[project]\nname = "demo"\ndependencies = ["requests"]\n',
        package("requests", optional=socks),
        package("pysocks"),
    )

    assert reach == {DEPENDENCIES: {"requests"}}


def test_an_edge_with_a_version_reaches_only_that_version() -> None:
    reach = reach_of(
        '[project]\nname = "demo"\ndependencies = ["a"]\n',
        package("a", Edge(n("b"), version="2.0")),
        package("b", Edge(n("old-only")), version="1.0"),
        package("b", Edge(n("new-only")), version="2.0"),
        package("old-only"),
        package("new-only"),
    )

    assert reach == {DEPENDENCIES: {"a", "b", "new-only"}}


def test_an_included_group_is_not_reached_twice_and_cycles_end() -> None:
    reach = reach_of(
        '[project]\nname = "demo"\n\n[dependency-groups]\n'
        'test = [{include-group = "dev"}, "demo"]\ndev = ["a"]\n',
        package("a", Edge(n("b"))),
        package("b", Edge(n("a"))),
    )

    assert reach == {("dependency-groups", "test"): set(), GROUP_DEV: {"a", "b"}}


# --- pulled_in_by -------------------------------------------------------------------------


def test_pulled_in_by_names_each_own_line_that_reaches_a_package_by_any_path() -> None:
    roots = all_dependency_lines(
        tomllib.loads(
            '[project]\nname = "demo"\ndependencies = ["requests", "urllib3>=2.6", "demo[cli]"]\n'
            "[dependency-groups]\ndev = [\"pre-commit; python_version >= '3.11'\"]\n"
        )
    )
    locked = [
        package("demo"),
        package(
            "requests", Edge(n("urllib3")), Edge(n("pysocks"), marker="sys_platform == 'win32'")
        ),
        package("pre-commit", Edge(n("virtualenv"))),
        package("virtualenv", Edge(n("urllib3"))),
        package("urllib3"),
        package("pysocks"),
    ]

    found = pulled_in_by(roots, locked, {OWN, X})

    assert found == {
        "urllib3": ("pre-commit", "requests"),
        "pysocks": ("requests",),
        "virtualenv": ("pre-commit",),
    }


# --- safe_floor_of ------------------------------------------------------------------------


def test_safe_floor_is_the_lowest_start_among_the_floor_lines() -> None:
    lines = all_dependency_lines(
        tomllib.loads(
            '[project]\nname = "demo"\ndependencies = ["urllib3>=2.8.0,!=2.9"]\n'
            '[dependency-groups]\ndev = ["urllib3>=1.0,>=2.6.3", "urllib3"]\n'
        )
    )

    assert safe_floor_of(lines) == "2.6.3"


def test_safe_floor_is_none_when_no_line_has_a_start() -> None:
    lines = all_dependency_lines(
        tomllib.loads('[project]\nname = "demo"\ndependencies = ["urllib3<3"]\n')
    )

    assert safe_floor_of(lines) is None


# --- floor_targets ------------------------------------------------------------------------


def test_the_runtime_list_alone_gets_the_floor_when_it_reaches_the_package() -> None:
    reach = {GROUP_DEV: {X}, DEPENDENCIES: {X}, EXTRA_CLI: {X}}

    assert floor_targets(X, reach, {}) == (DEPENDENCIES,)


def test_every_extra_that_reaches_the_package_gets_the_floor_and_no_group_does() -> None:
    reach = {DEPENDENCIES: set(), EXTRA_CLI: {X}, EXTRA_WEB: {X}, GROUP_DEV: {X}}

    assert floor_targets(X, reach, {}) == (EXTRA_CLI, EXTRA_WEB)


def test_groups_get_the_floor_when_nothing_published_reaches_the_package() -> None:
    reach: dict[Location, set[NormalizedName]] = {DEPENDENCIES: {n("other")}, GROUP_DEV: {X}}

    assert floor_targets(X, reach, {}) == (GROUP_DEV,)


def test_no_list_gets_the_floor_when_none_reaches_the_package() -> None:
    assert floor_targets(X, {DEPENDENCIES: set()}, {}) == ()


@pytest.mark.regression
def test_a_group_that_includes_another_chosen_group_gets_no_floor_line() -> None:
    reach = {GROUP_DEV: {X}, GROUP_SECRETS: {X}}

    assert floor_targets(X, reach, {GROUP_DEV: {GROUP_SECRETS}}) == (GROUP_SECRETS,)


def test_a_list_that_includes_a_chosen_list_through_another_list_gets_no_floor_line() -> None:
    reach = {GROUP_DEV: {X}, GROUP_SECRETS: {X}}
    includes = {GROUP_DEV: {GROUP_TEST}, GROUP_TEST: {GROUP_SECRETS}}

    assert floor_targets(X, reach, includes) == (GROUP_SECRETS,)


def test_an_extra_that_includes_another_chosen_extra_gets_no_floor_line() -> None:
    reach = {DEPENDENCIES: set(), EXTRA_CLI: {X}, EXTRA_WEB: {X}}

    assert floor_targets(X, reach, {EXTRA_WEB: {DEPENDENCIES, EXTRA_CLI}}) == (EXTRA_CLI,)


def test_lists_that_include_each_other_both_keep_the_floor() -> None:
    reach = {GROUP_DEV: {X}, GROUP_SECRETS: {X}}
    includes = {GROUP_DEV: {GROUP_SECRETS}, GROUP_SECRETS: {GROUP_DEV}}

    assert floor_targets(X, reach, includes) == (GROUP_DEV, GROUP_SECRETS)


def test_including_a_list_that_is_not_chosen_changes_nothing() -> None:
    reach = {GROUP_DEV: {X}, GROUP_SECRETS: {X}}

    assert floor_targets(X, reach, {GROUP_DEV: {GROUP_TEST}}) == (GROUP_DEV, GROUP_SECRETS)


# --- missing_floor_lists ------------------------------------------------------------------


def missing(
    dependencies: str, tables: str, includes: Includes | None = None
) -> tuple[Location, ...]:
    """Check urllib3 in a project where both requests and pytest depend on it."""
    text = f'[project]\nname = "demo"\ndependencies = [{dependencies}]\n{tables}'
    lines = all_dependency_lines(tomllib.loads(text))
    locked = [
        package("demo"),
        package("requests", Edge(X)),
        package("pytest", Edge(X)),
        package("ruff"),
        package("urllib3"),
    ]
    return missing_floor_lists(X, lines, locked, includes or {}, OWN)


GROUP_LINES = '[dependency-groups]\ntest = ["pytest", "urllib3>=2.6"]\n'


@pytest.mark.regression
def test_a_group_floor_does_not_cover_the_runtime_list() -> None:
    assert missing('"requests"', GROUP_LINES) == (DEPENDENCIES,)


def test_a_floor_line_does_not_count_as_installing_its_own_package() -> None:
    assert missing('"ruff"', GROUP_LINES) == ()


def test_a_runtime_floor_covers_every_list() -> None:
    assert missing('"requests", "urllib3>=2.6"', '[dependency-groups]\ntest = ["pytest"]\n') == ()


def test_each_group_without_a_floor_line_is_missing_one() -> None:
    tables = GROUP_LINES + 'dev = ["requests"]\n'

    assert missing("", tables) == (GROUP_DEV,)


def test_a_floor_line_in_an_included_group_covers_the_group() -> None:
    tables = '[dependency-groups]\ntest = ["urllib3>=2.6"]\ndev = ["requests"]\n'

    assert missing("", tables, {GROUP_DEV: {GROUP_TEST}}) == ()


def test_a_package_installed_only_under_a_condition_is_not_missing_a_line() -> None:
    assert missing("\"requests; sys_platform == 'win32'\"", GROUP_LINES) == ()


# --- parents_of ---------------------------------------------------------------------------


def test_parents_are_found_through_extras_and_leave_out_the_project() -> None:
    locked = [
        package("demo", Edge(X)),
        package("requests", Edge(X)),
        package("httpx", optional=(("brotli", (Edge(X),)),)),
        package("idna"),
    ]

    assert [p.name for p in parents_of(X, locked, OWN)] == ["requests", "httpx"]


# --- check_floor --------------------------------------------------------------------------

RELEASES = releases("1.26.0", "2.5.0", "2.6.0")
VULNERABLE = releases("1.26.0", "2.5.0")


class Rules:
    """A requires lookup that records the releases asked about."""

    def __init__(self, rules: dict[tuple[str, str], tuple[str, ...] | None]) -> None:
        self.rules = rules
        self.asked: list[tuple[str, str]] = []

    def __call__(self, name: NormalizedName, version: str) -> tuple[str, ...] | None:
        self.asked.append((name, version))
        return self.rules.get((name, version), ())


def check(
    parents: list[Parent], rules: Rules, vulnerable: list[Release] = VULNERABLE
) -> FloorCheck:
    return check_floor(X, parents, RELEASES, vulnerable, rules)


def test_a_floor_nothing_depends_on_is_not_needed() -> None:
    assert check([], Rules({})) == FloorCheck(
        False, "nothing other than this project depends on urllib3"
    )


def test_a_floor_with_no_vulnerable_release_left_is_not_needed() -> None:
    parents = [Parent(n("requests"), True, ("2.33.0",))]

    assert check(parents, Rules({}), []) == FloorCheck(
        False, "no release of urllib3 has a known advisory"
    )


def test_a_floor_is_not_needed_when_every_parent_excludes_the_vulnerable_versions() -> None:
    parents = [Parent(n("requests"), True, ("2.33.0",)), Parent(n("botocore"), True, ("1.0",))]
    rules = Rules(
        {
            ("requests", "2.33.0"): ("urllib3>=2.6,<3", "idna"),
            ("botocore", "1.0"): ("urllib3!=2.5.0,>=2; python_version >= '3.10'",),
        }
    )

    assert check(parents, rules) == FloorCheck(
        False,
        "every package that depends on urllib3 excludes its vulnerable versions "
        "(botocore, requests)",
    )


def test_a_parent_version_with_no_rule_for_the_package_does_not_keep_the_floor() -> None:
    parents = [Parent(n("requests"), True, ("2.0", "3.0"))]
    rules = Rules({("requests", "2.0"): ("urllib3>=2.6",), ("requests", "3.0"): ("idna",)})

    assert check(parents, rules).needed is False


def test_a_floor_is_needed_while_a_parent_allows_a_vulnerable_version() -> None:
    parents = [Parent(n("requests"), True, ("2.33.0",))]
    rules = Rules({("requests", "2.33.0"): ("urllib3<3,>=1.26",)})

    assert check(parents, rules) == FloorCheck(
        True, "requests 2.33.0 allows urllib3 1.26.0, 2.5.0", tuple(VULNERABLE)
    )


def test_the_check_stops_at_the_oldest_parent_version_that_allows_a_vulnerable_one() -> None:
    parents = [Parent(n("requests"), True, ("2.0", "2.1", "2.2"))]
    rules = Rules({("requests", "2.0"): ("urllib3>=2",), ("requests", "2.1"): ("urllib3>=1",)})

    result = check(parents, rules)

    assert result == FloorCheck(True, "requests 2.0 allows urllib3 2.5.0", (VULNERABLE[1],))
    assert rules.asked == [("requests", "2.0")]


def test_many_allowed_versions_are_shortened() -> None:
    many = releases("1.0", "1.1", "1.2", "1.3", "1.4", "2.0")
    parents = [Parent(n("requests"), True, ("2.0",))]

    result = check_floor(X, parents, many, many[:5], Rules({("requests", "2.0"): ("urllib3",)}))

    assert result.reason == "requests 2.0 allows urllib3 1.0, 1.1, 1.2 and 2 more"


def test_a_parent_not_from_pypi_keeps_the_floor_without_asking_pypi() -> None:
    parents = [Parent(n("mylib"), False, ("1.0",)), Parent(n("requests"), True, ("2.0",))]
    rules = Rules({("requests", "2.0"): ("urllib3>=2.6",)})

    result = check(parents, rules)

    assert result == FloorCheck(
        True, "cannot read the urllib3 rule of mylib, because it does not come from PyPI"
    )
    assert rules.asked == [("requests", "2.0")]


def test_a_rule_that_allows_a_vulnerable_version_is_named_before_one_that_cannot_be_read() -> None:
    parents = [Parent(n("aaa"), False, ("1.0",)), Parent(n("zzz"), True, ("2.0",))]

    result = check(parents, Rules({("zzz", "2.0"): ("urllib3",)}))

    assert result.reason == "zzz 2.0 allows urllib3 1.26.0, 2.5.0"


def test_a_release_with_no_dependency_data_keeps_the_floor() -> None:
    parents = [Parent(n("requests"), True, ("2.0",))]

    result = check(parents, Rules({("requests", "2.0"): None}))

    assert result == FloorCheck(
        True,
        "cannot read the urllib3 rule of requests 2.0, because PyPI lists no dependency data "
        "for it",
    )


def test_a_requirement_that_cannot_be_parsed_keeps_the_floor() -> None:
    parents = [Parent(n("requests"), True, ("2.0",))]

    result = check(parents, Rules({("requests", "2.0"): ("urllib3 >>= 2", "idna !! 1")}))

    assert result == FloorCheck(
        True, "cannot read the urllib3 rule of requests 2.0, because it is not a valid requirement"
    )

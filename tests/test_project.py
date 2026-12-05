"""Tests for reading the project: dependency lines from pyproject.toml, packages from uv.lock."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

import pytest
from packaging.utils import canonicalize_name

from audit_dependencies.errors import ProjectError
from audit_dependencies.project import (
    FLOORS_NEXT_STEP,
    Edge,
    FloorRecord,
    all_dependency_lines,
    dependency_lines,
    find_project,
    included_lists,
    project_name,
    read_floors,
    read_lock,
    split_by_source,
    transitive_packages,
)
from tests._fakes import lock_text

pytestmark = pytest.mark.unit

OWN = canonicalize_name("demo")

PYPROJECT = """
[project]
name = "Demo"
dependencies = [
    "KeyRing>=24,<26 ; sys_platform == 'win32'",
    "keyring>=25 ; sys_platform != 'win32'",
    "requests",
]

[project.optional-dependencies]
cli = ["demo[extra]", "click>=8"]

[dependency-groups]
test = ["pytest>=9.0.3,<10", {include-group = "lint"}]
lint = ["ruff>=0.15", "tool @ https://example.invalid/tool.whl"]
"""


def parse(text: str) -> dict[str, Any]:
    return tomllib.loads(text)


# --- dependency_lines ---------------------------------------------------------------------


def test_dependency_lines_reads_every_table_in_file_order() -> None:
    lines, _ = dependency_lines(parse(PYPROJECT), OWN)

    assert [(line.where, line.index, line.text) for line in lines] == [
        ("project.dependencies", 0, "KeyRing>=24,<26 ; sys_platform == 'win32'"),
        ("project.dependencies", 1, "keyring>=25 ; sys_platform != 'win32'"),
        ("project.dependencies", 2, "requests"),
        ("project.optional-dependencies.cli", 1, "click>=8"),
        ("dependency-groups.test", 0, "pytest>=9.0.3,<10"),
        ("dependency-groups.lint", 0, "ruff>=0.15"),
    ]


def test_dependency_lines_keeps_lines_for_one_package_apart_and_normalizes_names() -> None:
    lines, _ = dependency_lines(parse(PYPROJECT), OWN)

    assert [line.name for line in lines[:2]] == ["keyring", "keyring"]
    assert str(lines[0].requirement.marker) == 'sys_platform == "win32"'


def test_dependency_lines_skips_the_project_itself_and_url_lines() -> None:
    _, skipped = dependency_lines(parse(PYPROJECT), OWN)

    assert [(s.subject, s.where, s.reason) for s in skipped] == [
        ("demo[extra]", "project.optional-dependencies.cli", "names the project itself"),
        (
            "tool @ https://example.invalid/tool.whl",
            "dependency-groups.lint",
            "has a URL, not a PyPI version",
        ),
    ]


def test_all_dependency_lines_keeps_the_project_itself_and_url_lines() -> None:
    lines = all_dependency_lines(parse(PYPROJECT))

    assert [line.text for line in lines] == [
        "KeyRing>=24,<26 ; sys_platform == 'win32'",
        "keyring>=25 ; sys_platform != 'win32'",
        "requests",
        "demo[extra]",
        "click>=8",
        "pytest>=9.0.3,<10",
        "ruff>=0.15",
        "tool @ https://example.invalid/tool.whl",
    ]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ('[project]\nname = "d"\ndependencies = ["not a requirement!"]\n', "not a valid"),
        ('[project]\nname = "d"\ndependencies = [1]\n', "not a string"),
        ('[project]\nname = "d"\ndependencies = "x"\n', "not a list"),
        ('[project]\nname = "d"\noptional-dependencies = 1\n', "not a table"),
        ('[project]\nname = "d"\n[dependency-groups]\nt = [{path = "x"}]\n', "does not support"),
    ],
)
def test_dependency_lines_rejects_malformed_input(text: str, message: str) -> None:
    with pytest.raises(ProjectError, match=message):
        dependency_lines(parse(text), OWN)


# --- included_lists -----------------------------------------------------------------------


def test_included_lists_reads_include_group_and_lines_that_name_the_project() -> None:
    data = parse(
        '[project]\nname = "demo"\ndependencies = []\n'
        "[project.optional-dependencies]\n"
        'cli = ["click"]\nweb = ["Demo[CLI]"]\n'
        "[dependency-groups]\n"
        'Secrets = ["detect-secrets"]\n'
        'dev = [{include-group = "secrets"}, "demo", "ruff"]\n'
    )

    assert included_lists(data, OWN) == {
        ("project", "optional-dependencies", "web"): {
            ("project", "dependencies"),
            ("project", "optional-dependencies", "cli"),
        },
        ("dependency-groups", "dev"): {
            ("dependency-groups", "Secrets"),
            ("project", "dependencies"),
        },
    }


def test_included_lists_leaves_out_a_marker_line_and_names_that_match_no_list() -> None:
    data = parse(
        '[project]\nname = "demo"\n'
        "[project.optional-dependencies]\n"
        'web = ["demo[cli] ; sys_platform == \'win32\'", "demo[gone]"]\n'
        "[dependency-groups]\n"
        'dev = [{include-group = "missing"}]\n'
    )

    assert included_lists(data, OWN) == {
        ("project", "optional-dependencies", "web"): {("project", "dependencies")}
    }


# --- project_name -------------------------------------------------------------------------


def test_project_name_is_normalized() -> None:
    assert project_name(parse('[project]\nname = "My_Project"\n')) == "my-project"


def test_project_name_requires_a_name() -> None:
    with pytest.raises(ProjectError, match="no \\[project\\] name"):
        project_name(parse("[tool.x]\n"))


@pytest.mark.parametrize("field", ["dependencies", "optional-dependencies"])
def test_project_name_rejects_dynamic_dependencies(field: str) -> None:
    with pytest.raises(ProjectError, match="dynamic") as caught:
        project_name(parse(f'[project]\nname = "d"\ndynamic = ["{field}"]\n'))

    assert "uv audit --locked" in caught.value.next_step


# --- read_floors --------------------------------------------------------------------------


TABLE = "[tool.audit-dependencies.transitive]\n"


def test_read_floors_reads_the_record_in_file_order() -> None:
    data = parse(
        TABLE + 'urllib3 = { safe-floor = "2.8.0", used-by = ["botocore", "requests"] }\n'
        "idna = { used-by = [] }\n"
        "certifi = {}\n"
    )

    assert read_floors(data) == {
        "urllib3": FloorRecord("2.8.0", ("botocore", "requests")),
        "idna": FloorRecord(None, ()),
        "certifi": FloorRecord(None, ()),
    }


def test_read_floors_is_empty_without_the_table() -> None:
    assert read_floors(parse('[project]\nname = "d"\n\n[tool.ruff]\nline-length = 1\n')) == {}


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("[tool]\naudit-dependencies = 1\n", "tool.audit-dependencies in pyproject.toml is not"),
        (
            '[tool.audit-dependencies]\ntransitive = ["urllib3"]\n',
            "transitive in pyproject.toml is not a table",
        ),
        (
            TABLE + "PyYAML = {}\n",
            "'PyYAML' is not a normalized package name. Write it as 'pyyaml'",
        ),
        (TABLE + 'idna = ["GHSA-i"]\n', "idna in .* not a table"),
        (
            TABLE + 'idna = { used_by = ["requests"] }\n',
            "has keys other than safe-floor and used-by: used_by",
        ),
        (TABLE + "idna = { safe-floor = 3.15 }\n", 'safe-floor in .* not a string such as "2.8.0"'),
        (TABLE + "idna = { used-by = [1] }\n", "used-by in .* not a list of package names"),
        (TABLE + 'idna = { used-by = "requests" }\n', "used-by in .* not a list of package names"),
    ],
)
def test_read_floors_rejects_a_malformed_record(text: str, message: str) -> None:
    with pytest.raises(ProjectError, match=message) as caught:
        read_floors(parse(text))

    assert caught.value.next_step == FLOORS_NEXT_STEP


# --- find_project -------------------------------------------------------------------------


def test_find_project_walks_up_to_the_nearest_pyproject(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text("", encoding="utf-8")
    inner = tmp_path / "src" / "pkg"
    inner.mkdir(parents=True)

    assert find_project(inner) == tmp_path


def test_find_project_fails_without_a_pyproject(tmp_path: Path) -> None:
    with pytest.raises(ProjectError, match=r"No pyproject\.toml") as caught:
        find_project(tmp_path)

    assert "give the project folder as PATH" in caught.value.next_step


# --- read_lock ----------------------------------------------------------------------------


def test_read_lock_marks_pypi_packages(tmp_path: Path) -> None:
    lock = tmp_path / "uv.lock"
    lock.write_text(
        lock_text("demo", {"Idna": "3.10", "mylib": "1.0"}, {"mylib": '{ git = "https://x" }'}),
        encoding="utf-8",
    )

    packages = read_lock(lock)

    assert [(p.name, p.version, p.from_pypi, p.source) for p in packages] == [
        ("demo", "0.1.0", False, "editable = ."),
        ("idna", "3.10", True, "registry = https://pypi.org/simple"),
        ("mylib", "1.0", False, "git = https://x"),
    ]


def test_read_lock_reads_dependency_edges_and_extras(tmp_path: Path) -> None:
    lock = tmp_path / "uv.lock"
    extra = {
        "requests": (
            'dependencies = [\n    { name = "Urllib3" },\n'
            '    { name = "pysocks", marker = "sys_platform == \'win32\'" },\n'
            '    { name = "idna", version = "3.10", extra = ["all"] },\n]\n\n'
            "[package.optional-dependencies]\n"
            'socks = [{ name = "pysocks" }]'
        )
    }
    lock.write_text(lock_text("demo", {"requests": "2.33.0"}, extra=extra), encoding="utf-8")

    [_, requests] = read_lock(lock)

    assert requests.dependencies == (
        Edge(canonicalize_name("urllib3")),
        Edge(canonicalize_name("pysocks"), marker="sys_platform == 'win32'"),
        Edge(canonicalize_name("idna"), version="3.10", extras=("all",)),
    )
    assert requests.optional == (("socks", (Edge(canonicalize_name("pysocks")),)),)
    assert [e.name for e in requests.all_edges()] == ["urllib3", "pysocks", "idna", "pysocks"]


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        ('dependencies = "urllib3"', "'dependencies' is not a list"),
        ('dependencies = [{ version = "1" }]', "has no name"),
        ('dependencies = [{ name = "a", version = 1 }]', "version that is not text"),
        ('dependencies = [{ name = "a", marker = 1 }]', "marker that is not text"),
        ('dependencies = [{ name = "a", extra = "x" }]', "extras that are not a list"),
        ("optional-dependencies = 1", "'optional-dependencies' is not a table"),
    ],
)
def test_read_lock_rejects_malformed_edges(tmp_path: Path, entry: str, message: str) -> None:
    lock = tmp_path / "uv.lock"
    lock.write_text(lock_text("demo", {"requests": "2.33.0"}, extra={"requests": entry}), "utf-8")

    with pytest.raises(ProjectError, match=message):
        read_lock(lock)


def test_read_lock_requires_a_version_for_pypi_packages(tmp_path: Path) -> None:
    lock = tmp_path / "uv.lock"
    lock.write_text(
        '[[package]]\nname = "idna"\nsource = { registry = "https://pypi.org/simple" }\n',
        encoding="utf-8",
    )

    with pytest.raises(ProjectError, match="has no version"):
        read_lock(lock)


def test_read_lock_reports_invalid_toml(tmp_path: Path) -> None:
    lock = tmp_path / "uv.lock"
    lock.write_text("[[package]\n", encoding="utf-8")

    with pytest.raises(ProjectError, match="not valid TOML"):
        read_lock(lock)


def test_read_lock_reports_a_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ProjectError, match="Cannot read"):
        read_lock(tmp_path / "uv.lock")


# --- split_by_source and transitive_packages -----------------------------------------------


def _locked(tmp_path: Path, packages: dict[str, str], sources: dict[str, str]) -> Any:
    lock = tmp_path / "uv.lock"
    lock.write_text(lock_text("demo", packages, sources), encoding="utf-8")
    return read_lock(lock)


def test_split_by_source_skips_packages_not_from_pypi_or_not_locked(tmp_path: Path) -> None:
    text = '[project]\nname = "demo"\ndependencies = ["idna>=3", "mylib", "gone>=1"]\n'
    lines, _ = dependency_lines(parse(text), OWN)
    locked = _locked(tmp_path, {"idna": "3.10", "mylib": "1.0"}, {"mylib": '{ path = "../m" }'})

    kept, skipped = split_by_source(lines, locked)

    assert [line.text for line in kept] == ["idna>=3"]
    assert [(s.subject, s.reason) for s in skipped] == [
        ("mylib", "not from PyPI in uv.lock (path = ../m)"),
        ("gone>=1", "not in uv.lock"),
    ]


def test_transitive_packages_leaves_out_the_project_and_direct_dependencies(
    tmp_path: Path,
) -> None:
    locked = _locked(
        tmp_path,
        {"idna": "3.10", "urllib3": "2.5.0", "member": "0.1"},
        {"member": '{ editable = "member" }'},
    )

    kept, skipped = transitive_packages(locked, [canonicalize_name("idna")], OWN)

    assert [(p.name, p.version) for p in kept] == [("urllib3", "2.5.0")]
    assert [(s.subject, s.where) for s in skipped] == [("member 0.1", "uv.lock")]

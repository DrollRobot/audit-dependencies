"""Tests for reading package data from PyPI: versions and one release's dependency rules."""

from __future__ import annotations

from typing import Any

import pytest
from packaging.utils import NormalizedName, canonicalize_name
from packaging.version import Version

from audit_dependencies.errors import FetchError
from audit_dependencies.pypi import (
    fetch_releases,
    fetch_requires,
    file_version,
    parse_project_page,
    parse_release_page,
)
from tests._fakes import FakeIndex, release_page, simple_page

pytestmark = pytest.mark.unit

NAME: NormalizedName = canonicalize_name("key-ring")


# --- release pages (JSON API) -------------------------------------------------------------


def test_fetch_requires_asks_the_json_api_for_one_release() -> None:
    index = FakeIndex()
    index.requires[(NAME, "25.0")] = [
        "jaraco.classes",
        "pywin32-ctypes>=0.2; sys_platform=='win32'",
    ]

    requires = fetch_requires(index, NAME, "25.0")

    assert requires == ("jaraco.classes", "pywin32-ctypes>=0.2; sys_platform=='win32'")
    assert index.release_pages() == ["/pypi/key-ring/25.0/json"]


def test_a_null_requires_dist_reads_as_none() -> None:
    assert parse_release_page(NAME, "25.0", release_page("key-ring", "25.0", None)) is None


def test_the_name_and_version_may_be_written_differently() -> None:
    page = release_page("Key_Ring", "25.0.0", ["idna"])

    assert parse_release_page(NAME, "25.0", page) == ("idna",)


@pytest.mark.parametrize(
    ("page", "message"),
    [
        ([], "no 'info' object"),
        ({"info": None}, "no 'info' object"),
        (release_page("other", "25.0", []), "is for 'other'"),
        (release_page("key-ring", "26.0", []), "is for version '26.0'"),
        ({"info": {"name": "key-ring", "version": 25}}, "is for version 25"),
        ({"info": {"name": "key-ring", "version": "25.0", "requires_dist": "idna"}}, "not a list"),
        ({"info": {"name": "key-ring", "version": "25.0", "requires_dist": [1]}}, "not a list"),
    ],
)
def test_a_malformed_release_page_is_refused(page: Any, message: str) -> None:
    with pytest.raises(FetchError, match=message):
        parse_release_page(NAME, "25.0", page)


# --- project pages (Simple API) -----------------------------------------------------------


def test_versions_are_sorted_oldest_first() -> None:
    page = simple_page(NAME, {"25.10": False, "25.2": False, "25.0": False})

    releases = parse_project_page(NAME, page)

    assert [r.text for r in releases.releases] == ["25.0", "25.2", "25.10"]


def test_unparsable_versions_are_listed_not_checked() -> None:
    page = simple_page(NAME, {"1.0": False, "1.0-final-final": False, "dev": False})

    releases = parse_project_page(NAME, page)

    assert [r.text for r in releases.releases] == ["1.0"]
    assert releases.unparsable == ("1.0-final-final", "dev")


def test_a_version_is_yanked_only_when_every_file_is_yanked() -> None:
    page = simple_page(NAME, {"1.0": True, "2.0": False, "3.0": False})
    page["files"] += [
        {"filename": "key_ring-2.0.tar.gz", "yanked": "bad build"},
        {"filename": "key_ring-3.0.tar.gz", "yanked": False},
    ]
    page["versions"].append("4.0")

    yanked = {r.text: r.yanked for r in parse_project_page(NAME, page).releases}

    assert yanked == {"1.0": True, "2.0": False, "3.0": False, "4.0": False}


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"meta": {"api-version": "2.0"}}, "not supported"),
        ({"meta": {"api-version": "1.0"}}, "not supported"),
        ({"meta": {}}, "too old"),
        ({"meta": {"api-version": "one"}}, "MAJOR.MINOR"),
        ({"name": "other"}, "is for 'other'"),
        ({"versions": "1.0"}, "not a list of strings"),
        ({"files": [{"url": "x"}]}, "no filename"),
    ],
)
def test_malformed_pages_are_errors(change: dict[str, Any], message: str) -> None:
    page = {**simple_page(NAME, {"1.0": False}), **change}

    with pytest.raises(FetchError, match=message):
        parse_project_page(NAME, page)


def test_a_response_that_is_not_an_object_is_an_error() -> None:
    with pytest.raises(FetchError, match="not a JSON object"):
        parse_project_page(NAME, ["1.0"])


def test_fetch_releases_requests_the_normalized_json_page() -> None:
    index = FakeIndex()
    index.release(NAME, "1.0")

    releases = fetch_releases(index, NAME)

    assert index.requests == [("GET", "pypi.org", "/simple/key-ring/")]
    assert releases.releases[0].version == Version("1.0")


@pytest.mark.parametrize(
    ("filename", "expected"),
    [
        ("key_ring-25.0-py3-none-any.whl", "25.0"),
        ("Key.Ring-25.0.tar.gz", "25.0"),
        ("key_ring-25.0.zip", "25.0"),
        ("key_ring-25.0-py2.7.egg", None),
        ("broken.whl", None),
    ],
)
def test_file_version(filename: str, expected: str | None) -> None:
    version = file_version(filename)

    assert version == (Version(expected) if expected else None)

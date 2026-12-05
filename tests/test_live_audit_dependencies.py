"""Live: audit-dependencies against the real PyPI and OSV. Nothing here changes a remote system.

Run with:  uv run pytest -m live tests/test_live_audit_dependencies.py --no-cov

These tests check the facts the command relies on, which the PyPI and OSV docs do not all
state: OSV takes at most 1000 queries per batch, and OSV matches PyPI versions exactly. The
known advisory used is GHSA-6w46-j5rx-g56g, which affects pytest before 9.0.3.

The end-to-end tests run ``audit-dependencies --fix`` on a new project in a temporary folder.
They need uv on PATH, and run ``uv lock``, which downloads package metadata.
"""

from __future__ import annotations

import shutil
import tomllib
from collections.abc import Iterator
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

from audit_dependencies import cli
from audit_dependencies.errors import FetchError
from audit_dependencies.floors import FLOOR_COMMENT
from audit_dependencies.osv import BATCH_LIMIT, Query, query_batch
from audit_dependencies.pypi import fetch_releases, fetch_requires
from audit_dependencies.transport import OSV_HOST, HttpsTransport

pytestmark = [pytest.mark.live]

PYTEST = canonicalize_name("pytest")
ADVISORY = "GHSA-6w46-j5rx-g56g"


@pytest.fixture
def https() -> Iterator[HttpsTransport]:
    transport = HttpsTransport()
    yield transport
    transport.close()


@pytest.mark.integration
def test_osv_reports_the_advisory_only_for_versions_before_the_fix(https: HttpsTransport) -> None:
    found = query_batch(https, [Query(PYTEST, "9.0.2"), Query(PYTEST, "9.0.3")])

    assert ADVISORY in found[Query(PYTEST, "9.0.2")]
    assert ADVISORY not in found[Query(PYTEST, "9.0.3")]


@pytest.mark.integration
def test_osv_batch_limit_is_still_1000(https: HttpsTransport) -> None:
    query = {"package": {"name": PYTEST, "ecosystem": "PyPI"}, "version": "9.0.3"}

    accepted = https.post(OSV_HOST, "/v1/querybatch", {"queries": [query] * BATCH_LIMIT})
    with pytest.raises(FetchError) as refused:
        https.post(OSV_HOST, "/v1/querybatch", {"queries": [query] * (BATCH_LIMIT + 1)})

    assert len(accepted["results"]) == BATCH_LIMIT
    assert refused.value.status == 400


@pytest.mark.integration
def test_pypi_lists_versions_with_the_api_this_command_reads(https: HttpsTransport) -> None:
    releases = fetch_releases(https, PYTEST)

    assert Version("9.0.3") in {r.version for r in releases.releases}


@pytest.mark.integration
def test_pypi_lists_a_releases_dependency_rules(https: HttpsTransport) -> None:
    requires = fetch_requires(https, canonicalize_name("requests"), "2.33.0")

    assert requires is not None
    rules = [
        Requirement(r) for r in requires if canonicalize_name(Requirement(r).name) == "urllib3"
    ]
    assert [str(rule.specifier) for rule in rules] == ["<3,>=1.26"]


@pytest.mark.e2e
@pytest.mark.slow
def test_fix_keeps_a_floor_a_parent_needs_and_removes_one_nothing_needs(tmp_path: Path) -> None:
    if shutil.which("uv") is None:
        pytest.skip("uv is not installed")
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.11"\n'
        "dependencies = [\n"
        '    "requests>=2.33,<3",\n'
        f'    "urllib3>=2.6.0",  # {FLOOR_COMMENT}\n'
        f'    "six>=1.16",  # {FLOOR_COMMENT}\n'
        "]\n\n"
        "[tool.audit-dependencies.transitive]\n"
        'urllib3 = { safe-floor = "2.6.0", used-by = ["requests"] }\n'
        "six = { used-by = [] }\n",
        encoding="utf-8",
    )

    code = cli.main([str(tmp_path), "--fix"])

    data = tomllib.loads((tmp_path / "pyproject.toml").read_text("utf-8"))
    lines = [Requirement(line) for line in data["project"]["dependencies"]]
    names = [canonicalize_name(r.name) for r in lines]
    recorded = data["tool"]["audit-dependencies"]["transitive"]
    assert code == 0
    assert names[:2] == ["requests", "urllib3"]
    assert "six" not in names
    assert sorted(recorded) == sorted(names[1:])
    for line in lines[1:]:
        [start] = [s.version for s in line.specifier if s.operator == ">="]
        assert recorded[canonicalize_name(line.name)] == {
            "safe-floor": start,
            "used-by": ["requests"],
        }


@pytest.mark.e2e
@pytest.mark.slow
def test_fix_raises_a_vulnerable_floor_in_a_new_project(tmp_path: Path) -> None:
    if shutil.which("uv") is None:
        pytest.skip("uv is not installed")
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.11"\n'
        'dependencies = [\n    "pytest>=9.0,<10",\n]\n',
        encoding="utf-8",
    )

    code = cli.main([str(tmp_path), "--fix"])

    text = (tmp_path / "pyproject.toml").read_text("utf-8")
    lines = tomllib.loads(text)["project"]["dependencies"]
    [line] = [x for x in lines if canonicalize_name(Requirement(x).name) == PYTEST]
    [floor] = [s.version for s in Requirement(line).specifier if s.operator == ">="]
    assert code == 0
    assert Version(floor) > Version("9.0.2")
    assert ADVISORY not in text
    assert (tmp_path / "uv.lock").is_file()

"""Fakes for the audit-dependencies tests: PyPI, OSV and uv, with no network and no subprocess.

``FakeIndex`` answers the requests the audit sends to pypi.org and api.osv.dev, from data a test
sets up. ``FakeUv`` records the uv commands the audit runs, and can rewrite uv.lock the way a
real ``uv lock`` would.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from audit_dependencies.pypi import ACCEPT, ACCEPT_JSON_API
from audit_dependencies.transport import OSV_HOST, PYPI_HOST
from audit_dependencies.uv import UvResult


def simple_page(
    name: str, versions: Mapping[str, bool], api_version: str = "1.4"
) -> dict[str, Any]:
    """Build a PyPI Simple API project page with one wheel per version.

    Args:
        name: The normalized package name.
        versions: Each version text, and whether its wheel is yanked.
        api_version: The page's ``meta.api-version``.

    Returns:
        The page, as parsed JSON.
    """
    stem = name.replace("-", "_")
    return {
        "meta": {"api-version": api_version},
        "name": name,
        "versions": list(versions),
        "files": [
            {"filename": f"{stem}-{version}-py3-none-any.whl", "yanked": yanked}
            for version, yanked in versions.items()
        ],
    }


def release_page(name: str, version: str, requires: list[str] | None) -> dict[str, Any]:
    """Build a PyPI JSON API release page.

    Args:
        name: The package name.
        version: The version text.
        requires: The ``info.requires_dist`` value.

    Returns:
        The page, as parsed JSON.
    """
    return {"info": {"name": name, "version": version, "requires_dist": requires}}


def advisory_record(
    advisory_id: str,
    *,
    package: str = "",
    fixed: Iterable[str] = (),
    aliases: Iterable[str] = (),
    summary: str = "A problem",
    withdrawn: bool = False,
) -> dict[str, Any]:
    """Build an OSV advisory record.

    Args:
        advisory_id: The advisory ID.
        package: The affected PyPI package.
        fixed: The versions that fix it.
        aliases: Other IDs for the same issue.
        summary: The summary.
        withdrawn: Mark the advisory as withdrawn.

    Returns:
        The record, as parsed JSON.
    """
    events: list[dict[str, str]] = [{"introduced": "0"}, *({"fixed": f} for f in fixed)]
    record: dict[str, Any] = {
        "id": advisory_id,
        "aliases": list(aliases),
        "summary": summary,
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": package},
                "ranges": [{"type": "ECOSYSTEM", "events": events}],
            }
        ],
    }
    if withdrawn:
        record["withdrawn"] = "2026-01-01T00:00:00Z"
    return record


class FakeIndex:
    """Answers the audit's PyPI and OSV requests from data set up by a test."""

    def __init__(self) -> None:
        """Start with no packages and no advisories.

        ``requires`` holds each release's ``requires_dist``. A release not in it has an empty
        list: no dependencies.
        """
        self.packages: dict[str, dict[str, bool]] = {}
        self.requires: dict[tuple[str, str], list[str] | None] = {}
        self.vulns: dict[tuple[str, str], list[str]] = {}
        self.advisories: dict[str, dict[str, Any]] = {}
        self.requests: list[tuple[str, str, str]] = []
        self.batches: list[list[dict[str, Any]]] = []

    def release(self, name: str, *versions: str, yanked: Iterable[str] = ()) -> None:
        """Add released versions of a package.

        Args:
            name: The normalized package name.
            versions: The version texts.
            yanked: The versions whose files are yanked.
        """
        yanked_set = set(yanked)
        page = self.packages.setdefault(name, {})
        for version in versions:
            page[version] = version in yanked_set

    def vulnerable(
        self,
        name: str,
        versions: Iterable[str],
        advisory_id: str,
        *,
        fixed: Iterable[str] = (),
        aliases: Iterable[str] = (),
        summary: str = "A problem",
        withdrawn: bool = False,
    ) -> None:
        """Make OSV return an advisory for some versions of a package.

        Args:
            name: The normalized package name.
            versions: The affected version texts.
            advisory_id: The advisory ID.
            fixed: The versions that fix it.
            aliases: Other IDs for the same issue.
            summary: The summary.
            withdrawn: Mark the advisory as withdrawn.
        """
        for version in versions:
            self.vulns.setdefault((name, version), []).append(advisory_id)
        self.advisories[advisory_id] = advisory_record(
            advisory_id,
            package=name,
            fixed=fixed,
            aliases=aliases,
            summary=summary,
            withdrawn=withdrawn,
        )

    def get(self, host: str, path: str, headers: Mapping[str, str] | None = None) -> Any:
        """Answer a GET request.

        Args:
            host: The host.
            path: The path.
            headers: The request headers.

        Returns:
            The parsed JSON response.
        """
        self.requests.append(("GET", host, path))
        if host == PYPI_HOST and path.startswith("/pypi/"):
            assert (headers or {}).get("Accept") == ACCEPT_JSON_API
            _, _, name, version, _ = path.split("/")
            name, version = unquote(name), unquote(version)
            return release_page(name, version, self.requires.get((name, version), []))
        if host == PYPI_HOST:
            assert (headers or {}).get("Accept") == ACCEPT
            name = path.split("/")[2]
            return simple_page(name, self.packages[name])
        assert host == OSV_HOST
        return self.advisories[unquote(path.rsplit("/", 1)[1])]

    def post(self, host: str, path: str, body: Any) -> Any:
        """Answer an OSV querybatch request.

        Args:
            host: The host.
            path: The path.
            body: The request body.

        Returns:
            The parsed JSON response.
        """
        assert (host, path) == (OSV_HOST, "/v1/querybatch")
        self.requests.append(("POST", host, path))
        queries = body["queries"]
        self.batches.append(queries)
        results: list[dict[str, Any]] = []
        for query in queries:
            ids = self.vulns.get((query["package"]["name"], query["version"]), [])
            results.append({"vulns": [{"id": i, "modified": "2026-01-01T00:00:00Z"} for i in ids]})
        return {"results": results}

    def asked_about(self, name: str) -> bool:
        """Return whether any request named a package.

        Args:
            name: The normalized package name.

        Returns:
            True when a PyPI page or an OSV query was requested for it.
        """
        in_batches = any(q["package"]["name"] == name for b in self.batches for q in b)
        in_pages = any(
            path == f"/simple/{name}/" or path.startswith(f"/pypi/{name}/")
            for _, _, path in self.requests
        )
        return in_batches or in_pages

    def release_pages(self) -> list[str]:
        """Return the paths of the JSON API release pages requested, in order.

        Returns:
            Such as ``/pypi/keyring/25.0/json``.
        """
        return [path for _, _, path in self.requests if path.startswith("/pypi/")]


class FakeUv:
    """Records uv commands. Can fail a command, or rewrite uv.lock when one runs."""

    def __init__(self) -> None:
        """Start with every command succeeding and doing nothing."""
        self.calls: list[tuple[str, ...]] = []
        self.failures: dict[tuple[str, ...], str] = {}
        self.on_run: Callable[[tuple[str, ...]], None] | None = None

    def run(self, *args: str) -> UvResult:
        """Record a command and return its outcome.

        Args:
            args: The arguments after ``uv``.

        Returns:
            A failure when the test set one for these arguments, else success.
        """
        self.calls.append(args)
        if args in self.failures:
            return UvResult(False, self.failures[args])
        if self.on_run is not None:
            self.on_run(args)
        return UvResult(True, "")


def lock_text(
    project: str,
    packages: Mapping[str, str],
    sources: Mapping[str, str] | None = None,
    extra: Mapping[str, str] | None = None,
) -> str:
    """Build a uv.lock with the project and one entry per package.

    Args:
        project: The project's name.
        packages: Each package name and its locked version.
        sources: For packages not from PyPI, their source as a TOML inline table.
        extra: For some packages, TOML text to add at the end of the entry, such as
            ``dependencies = [{ name = "urllib3" }]``.

    Returns:
        The file text.
    """
    sources = sources or {}
    extra = extra or {}
    out = [
        "version = 1",
        "revision = 3",
        'requires-python = ">=3.11"',
        "",
        "[[package]]",
        f'name = "{project}"',
        'version = "0.1.0"',
        'source = { editable = "." }',
    ]
    for name, version in packages.items():
        source = sources.get(name, '{ registry = "https://pypi.org/simple" }')
        out += [
            "",
            "[[package]]",
            f'name = "{name}"',
            f'version = "{version}"',
            f"source = {source}",
        ]
        if name in extra:
            out.append(extra[name])
    return "\n".join(out) + "\n"


def write_project(
    root: Path,
    pyproject: str,
    locked: Mapping[str, str],
    sources: Mapping[str, str] | None = None,
    extra: Mapping[str, str] | None = None,
) -> None:
    """Write pyproject.toml and uv.lock for a project named ``demo``.

    Args:
        root: The project folder.
        pyproject: The pyproject.toml text.
        locked: Each locked package and its version.
        sources: For packages not from PyPI, their source as a TOML inline table.
        extra: For some packages, TOML text to add at the end of the lock entry.
    """
    (root / "pyproject.toml").write_text(pyproject, encoding="utf-8", newline="\n")
    (root / "uv.lock").write_text(lock_text("demo", locked, sources, extra), encoding="utf-8")

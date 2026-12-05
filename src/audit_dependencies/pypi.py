"""Read package data from PyPI: every released version, and one release's dependency rules.

Released versions come from the Simple API, in its JSON form.
Request: ``GET https://pypi.org/simple/<normalized name>/`` with the header
``Accept: application/vnd.pypi.simple.v1+json``.

The response's top-level ``versions`` list holds every version uploaded. It was added in API
version 1.1, so an older or newer major API version is an error.

Yanked status is stored per file. A version counts as yanked when it has files and all of them
are yanked. pip skips yanked versions unless pinned exactly, but people may already have them
installed, so the audit checks them and marks them.

One release's dependency rules come from the JSON API.
Request: ``GET https://pypi.org/pypi/<normalized name>/<version>/json``. The rules are the
``info.requires_dist`` list of PEP 508 strings. PyPI sets it to null when the release's
metadata lists no dependencies, or when PyPI did not record them.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from packaging.utils import (
    InvalidSdistFilename,
    InvalidWheelFilename,
    NormalizedName,
    canonicalize_name,
    parse_sdist_filename,
    parse_wheel_filename,
)
from packaging.version import InvalidVersion, Version

from audit_dependencies.errors import FetchError
from audit_dependencies.transport import PYPI_HOST, Transport

ACCEPT = "application/vnd.pypi.simple.v1+json"
ACCEPT_JSON_API = "application/json"
API_MAJOR = 1
MIN_API_MINOR = 1


@dataclass(frozen=True)
class Release:
    """One released version of a package.

    Attributes:
        text: The version as PyPI lists it. OSV is asked about this exact text.
        version: The version, parsed.
        yanked: Every file of this version is yanked.
    """

    text: str
    version: Version
    yanked: bool


@dataclass(frozen=True)
class Releases:
    """Every released version of one package.

    Attributes:
        name: The package name, normalized.
        releases: The versions ``packaging`` can parse, oldest first.
        unparsable: The version strings ``packaging`` cannot parse. pip cannot install those
            either, so they are not checked.
    """

    name: NormalizedName
    releases: tuple[Release, ...]
    unparsable: tuple[str, ...]


def fetch_releases(transport: Transport, name: NormalizedName) -> Releases:
    """Get every released version of a package from PyPI.

    Args:
        transport: The HTTP client.
        name: The package name, normalized per PEP 503.

    Returns:
        The package's versions.

    Raises:
        FetchError: The request failed, or the response is not in the expected form.
    """
    path = f"/simple/{quote(name, safe='')}/"
    data = transport.get(PYPI_HOST, path, {"Accept": ACCEPT})
    return parse_project_page(name, data)


def parse_project_page(name: NormalizedName, data: Any) -> Releases:
    """Read the versions and yanked status from a Simple API project page.

    Args:
        name: The package name the page was requested for, normalized.
        data: The parsed JSON response.

    Returns:
        The package's versions.

    Raises:
        FetchError: The response is not in the expected form, or is for another package.
    """
    where = f"PyPI page for {name}"
    if not isinstance(data, dict):
        raise FetchError(f"{where}: the response is not a JSON object")
    _check_api_version(where, data.get("meta"))
    if data.get("name") != name:
        raise FetchError(f"{where}: the response is for {data.get('name')!r}")
    versions = data.get("versions")
    if not isinstance(versions, list) or not all(isinstance(v, str) for v in versions):
        raise FetchError(f"{where}: 'versions' is not a list of strings")
    files = data.get("files", [])
    if not isinstance(files, list):
        raise FetchError(f"{where}: 'files' is not a list")

    yanked_flags: dict[Version, list[bool]] = {}
    for entry in files:
        if not isinstance(entry, dict) or not isinstance(entry.get("filename"), str):
            raise FetchError(f"{where}: a file entry has no filename")
        version = file_version(entry["filename"])
        if version is not None:
            yanked_flags.setdefault(version, []).append(bool(entry.get("yanked", False)))

    releases: dict[Version, Release] = {}
    unparsable: list[str] = []
    for text in versions:
        try:
            version = Version(text)
        except InvalidVersion:
            unparsable.append(text)
            continue
        flags = yanked_flags.get(version, [])
        releases.setdefault(version, Release(text, version, bool(flags) and all(flags)))
    ordered = tuple(releases[version] for version in sorted(releases))
    return Releases(name, ordered, tuple(unparsable))


def fetch_requires(
    transport: Transport, name: NormalizedName, version: str
) -> tuple[str, ...] | None:
    """Get the dependency rules of one release from PyPI.

    Args:
        transport: The HTTP client.
        name: The package name, normalized per PEP 503.
        version: The version text, as PyPI or uv.lock lists it.

    Returns:
        The release's ``Requires-Dist`` strings, or ``None`` when PyPI lists none.

    Raises:
        FetchError: The request failed, or the response is not in the expected form.
    """
    path = f"/pypi/{quote(name, safe='')}/{quote(version, safe='')}/json"
    data = transport.get(PYPI_HOST, path, {"Accept": ACCEPT_JSON_API})
    return parse_release_page(name, version, data)


def parse_release_page(name: NormalizedName, version: str, data: Any) -> tuple[str, ...] | None:
    """Read the dependency rules from a JSON API release page.

    Args:
        name: The package name the page was requested for, normalized.
        version: The version text the page was requested for.
        data: The parsed JSON response.

    Returns:
        The ``info.requires_dist`` strings, or ``None`` when the value is null.

    Raises:
        FetchError: The response is not in the expected form, or is for another release.
    """
    where = f"PyPI release page for {name} {version}"
    info = data.get("info") if isinstance(data, dict) else None
    if not isinstance(info, dict):
        raise FetchError(f"{where}: the response has no 'info' object")
    found_name, found_version = info.get("name"), info.get("version")
    if not isinstance(found_name, str) or canonicalize_name(found_name) != name:
        raise FetchError(f"{where}: the response is for {found_name!r}")
    if not isinstance(found_version, str) or not _same_version(found_version, version):
        raise FetchError(f"{where}: the response is for version {found_version!r}")
    requires = info.get("requires_dist")
    if requires is None:
        return None
    if not isinstance(requires, list) or not all(isinstance(r, str) for r in requires):
        raise FetchError(f"{where}: 'requires_dist' is not a list of strings")
    return tuple(requires)


def _same_version(first: str, second: str) -> bool:
    """Tell whether two version texts name the same version.

    Args:
        first: A version text.
        second: Another version text.

    Returns:
        ``True`` when both parse to the same version, or are the same text.
    """
    if first == second:
        return True
    try:
        return Version(first) == Version(second)
    except InvalidVersion:
        return False


def file_version(filename: str) -> Version | None:
    """Return the version in a wheel or sdist file name.

    Args:
        filename: The file name, such as ``pytest-9.0.3-py3-none-any.whl``.

    Returns:
        The version, or ``None`` for other file types and names that cannot be parsed.
    """
    try:
        if filename.endswith(".whl"):
            return parse_wheel_filename(filename)[1]
        if filename.endswith((".tar.gz", ".zip")):
            return parse_sdist_filename(filename)[1]
    except (InvalidWheelFilename, InvalidSdistFilename, InvalidVersion):  # fmt: skip
        return None
    return None


def _check_api_version(where: str, meta: Any) -> None:
    """Check that the response uses API version 1.1 or a later 1.x.

    Args:
        where: Names the response in error messages.
        meta: The response's ``meta`` value.

    Raises:
        FetchError: The version is missing, not 1.x, or older than 1.1. The spec says a
            response without a version is version 1.0, which has no ``versions`` key.
    """
    text = meta.get("api-version") if isinstance(meta, dict) else None
    if not isinstance(text, str):
        raise FetchError(f"{where}: no meta.api-version, so the API is 1.0, which is too old")
    try:
        major, minor = (int(part) for part in text.split("."))
    except ValueError as error:
        raise FetchError(f"{where}: meta.api-version {text!r} is not MAJOR.MINOR") from error
    if major != API_MAJOR or minor < MIN_API_MINOR:
        raise FetchError(
            f"{where}: API version {text} is not supported; this command reads 1.1 to 1.x"
        )

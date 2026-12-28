"""Release logic for merging Dependabot security fixes on their own.

A GitHub Actions workflow runs this script on the runner's system Python, so it
must parse and run on Python 3.11 and later, and it uses only the standard
library. It never calls ``pip`` or anything that installs or builds
dependencies. Only ``prepare`` calls ``uv``, and only ``uv audit`` and
``uv export`` on a lockfile (both with ``--frozen`` and ``--no-build``), so
nothing is resolved, installed or built.

Most of it is pure logic: lockfile differences, version numbers and changelog
edits. The ``select`` command talks to GitHub through the ``gh`` program, which
reads its token from ``GH_TOKEN``; this script never handles tokens. The repo
can be on github.com or on <org>.ghe.com: the runner's ``GITHUB_SERVER_URL``
tells which. ``select`` reads the checked-out ``main`` with plain git commands,
and a pull request's files through the GitHub API. ``prepare`` reads the files
of two checkouts it is given, ``main`` and the pull request's head, as text.
This script never runs a pull request's code.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import time
import tomllib
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, date, datetime
from itertools import zip_longest
from pathlib import Path
from typing import Any
from urllib.parse import quote

DEPENDABOT = "dependabot[bot]"
CHECK_NAME = "CI summary"
ALLOWED_DEPENDABOT_FILES = frozenset({"pyproject.toml", "uv.lock"})
# Packages whose every new version a person must read before it is merged.
REVIEWED_BY_A_PERSON = frozenset({"pytest-timing"})
_ACTIONS_PREFIX = "dependabot/github_actions/"
_MERGE_BACK_PREFIX = "security-merge-back/"
_MAIN = "main"
_DEVELOP = "develop"
# GitHub lists at most this many files for one commit.
_COMMIT_FILE_LIMIT = 300
# GitHub lists at most this many commits for one pull request, even with paging.
_COMMIT_LIST_LIMIT = 250
_GITHUB_COM = "github.com"
# The servers the script works with: github.com, and one name below ghe.com.
_SERVER_URL = re.compile(
    r"https://(github\.com|[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.ghe\.com)/?", re.IGNORECASE
)
_HTTP_STATUS = re.compile(r"\(HTTP (\d{3})\)")
_NAME_RUNS = re.compile(r"[-_.]+")
_AUDIT_SCHEMA_VERSION = "preview"
_LINK_LINE = re.compile(r"^\[(?P<label>[^\]]+)\]: \S+")
_SECTION_HEADING = re.compile(r"^## \[(?P<label>[^\]]+)\]")
_UNRELEASED_HEADING = "## [Unreleased]"
_RELEASE_TITLE = "Automated release: Dependabot Security update"
# The entry for an update whose lockfile names no changed version a user gets, such as a
# container image that changed only in its markers.
_FALLBACK_LINE = "- Updates dependencies to apply a Dependabot security update."
_TAG = re.compile(r"v([0-9]+)\.([0-9]+)\.([0-9]+)")
_RELEASE_NUMBERS = re.compile(r"^\d+(?:\.\d+)*")
_VERSION_LINE = re.compile(r'^(?P<head>version\s*=\s*)"[^"]*"(?P<tail>.*)$', re.DOTALL)
_EXTRA_PREFIX = "extra:"
RELEASE_FILES = ("pyproject.toml", "uv.lock", "CHANGELOG.md")
_PLAN_ACTIONS = frozenset({"merge_main", "commit_release", "merge", "wait"})
_PLAN_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
_SHA = re.compile(r"[0-9a-f]{40}")
_HEAD_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]*")
_REQUIREMENT_NAME = re.compile(r"[A-Za-z0-9._-]+")
_TAG_PATTERN = "v[0-9]*.[0-9]*.[0-9]*"
# What a container image installs; these mirror the Dockerfile's
# ``uv sync --no-dev --no-editable``.
_EXPORT_FLAGS = (
    "--frozen",
    "--offline",
    "--no-build",
    "--no-dev",
    "--no-editable",
    "--no-emit-project",
    "--no-hashes",
    "--no-header",
)


@dataclass(frozen=True)
class PackageChange:
    """One package whose version differs between two lockfiles.

    Attributes:
        name: Package name as written in the lockfile.
        old: Version in the old lockfile, or None when the package is new.
        new: Version in the new lockfile, or None when the package was removed.
    """

    name: str
    old: str | None
    new: str | None


@dataclass(frozen=True)
class Advisory:
    """One known vulnerability reported by ``uv audit``.

    Attributes:
        id: The advisory id shown to people, such as a GHSA id.
        package: Name of the affected package.
    """

    id: str
    package: str


def lock_version_sets(lock_text: str) -> dict[str, frozenset[str]]:
    """Read every version of every package from a ``uv.lock`` file.

    uv lists a package more than once when different Python versions or markers
    resolve to different versions.

    Args:
        lock_text: Contents of the lockfile.

    Returns:
        Package name -> all versions listed for it.
    """
    found: dict[str, set[str]] = {}
    for package in tomllib.loads(lock_text).get("package", []):
        if "version" in package:
            found.setdefault(package["name"], set()).add(package["version"])
    return {name: frozenset(versions) for name, versions in found.items()}


def lock_versions(lock_text: str) -> dict[str, str]:
    """Read every package version from a ``uv.lock`` file.

    Args:
        lock_text: Contents of the lockfile.

    Returns:
        Package name -> version, for each ``[[package]]`` that has a version.
    """
    data = tomllib.loads(lock_text)
    return {
        package["name"]: package["version"]
        for package in data.get("package", [])
        if "version" in package
    }


def lock_changes(old_lock: str, new_lock: str, *, skip: str) -> list[PackageChange]:
    """List the packages that were changed, added or removed between two lockfiles.

    Args:
        old_lock: Contents of the old lockfile.
        new_lock: Contents of the new lockfile.
        skip: Name of the project itself, which is left out.

    Returns:
        The changes, sorted by package name.
    """
    old = lock_versions(old_lock)
    new = lock_versions(new_lock)
    changes = []
    for name in sorted(old.keys() | new.keys()):
        if name == skip or old.get(name) == new.get(name):
            continue
        changes.append(PackageChange(name=name, old=old.get(name), new=new.get(name)))
    return changes


def _release_numbers(version: str) -> list[int]:
    """Read the leading release numbers of a version.

    Args:
        version: A version such as ``1.2.3`` or ``1.0.0.post1``.

    Returns:
        The leading dotted numbers, as integers.

    Raises:
        ValueError: If the version does not start with a number.
    """
    match = _RELEASE_NUMBERS.match(version)
    if match is None:
        raise ValueError(f"Not a version number: {version!r}")
    return [int(part) for part in match.group(0).split(".")]


def is_major(old: str, new: str) -> bool:
    """Say whether an update is a major one.

    A major update changes the first release number. For ``0.x`` versions it
    changes the second number instead, because those may break at any step.

    Args:
        old: The old version.
        new: The new version.

    Returns:
        True if the update is a major one.

    Raises:
        ValueError: If either version does not start with a number.
    """
    old_parts = [*_release_numbers(old), 0]
    new_parts = [*_release_numbers(new), 0]
    if old_parts[0] != new_parts[0]:
        return True
    return old_parts[0] == 0 and old_parts[1] != new_parts[1]


def project_requirements(pyproject_text: str) -> dict[str, tuple[str, ...]]:
    """Read the requirements that reach the people who use the package.

    Args:
        pyproject_text: Contents of ``pyproject.toml``.

    Returns:
        Group -> requirement strings. The key ``""`` holds ``[project]``
        dependencies, and ``"extra:<name>"`` holds each optional group.
    """
    project = tomllib.loads(pyproject_text).get("project", {})
    groups = {"": tuple(project.get("dependencies", []))}
    for name, requirements in project.get("optional-dependencies", {}).items():
        groups[f"{_EXTRA_PREFIX}{name}"] = tuple(requirements)
    return groups


def set_project_version(pyproject_text: str, version: str) -> str:
    """Set the version in the ``[project]`` table, leaving the rest unchanged.

    Args:
        pyproject_text: Contents of ``pyproject.toml``.
        version: The new version.

    Returns:
        The updated text.

    Raises:
        ValueError: If ``[project]`` has no ``version = "..."`` line.
    """
    lines = pyproject_text.splitlines(keepends=True)
    in_project = False
    for index, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("["):
            in_project = stripped.split("#")[0].strip() == "[project]"
            continue
        if not in_project:
            continue
        match = _VERSION_LINE.match(line)
        if match:
            lines[index] = f'{match.group("head")}"{version}"{match.group("tail")}'
            return "".join(lines)
    raise ValueError('No version = "..." line in the [project] table')


def set_lock_version(lock_text: str, project: str, version: str) -> str:
    """Set the project's own version in ``uv.lock``, leaving the rest unchanged.

    Args:
        lock_text: Contents of the lockfile.
        project: Name of the project.
        version: The new version.

    Returns:
        The updated text.

    Raises:
        ValueError: If the lockfile has no block for the project itself.
    """
    lines = lock_text.splitlines(keepends=True)
    starts = [i for i, line in enumerate(lines) if line.strip() == "[[package]]"]
    for start, end in zip(starts, [*starts[1:], len(lines)], strict=True):
        block = lines[start + 1 : end]
        top = []
        for line in block:
            if line.startswith("["):
                break
            top.append(line)
        names = [line.strip() for line in top]
        own = f'name = "{project}"' in names and (
            'source = { editable = "." }' in names or 'source = { virtual = "." }' in names
        )
        if not own:
            continue
        for offset, line in enumerate(top):
            match = _VERSION_LINE.match(line)
            if match:
                index = start + 1 + offset
                lines[index] = f'{match.group("head")}"{version}"{match.group("tail")}'
                return "".join(lines)
    raise ValueError(f"No block for project {project!r} in the lockfile")


def next_patch(tag: str) -> str:
    """Work out the next patch version from the last release tag.

    Args:
        tag: A tag such as ``v1.2.3``.

    Returns:
        The next version, such as ``1.2.4``.

    Raises:
        ValueError: If the tag is not of the form ``vMAJOR.MINOR.PATCH``.
    """
    match = _TAG.fullmatch(tag)
    if match is None:
        raise ValueError(f"Not a release tag like v1.2.3: {tag!r}")
    major, minor, patch = (int(part) for part in match.groups())
    return f"{major}.{minor}.{patch + 1}"


def parse_audit(output: str) -> set[Advisory]:
    """Read the vulnerabilities from ``uv audit --output-format json``.

    Args:
        output: The JSON that ``uv audit`` printed.

    Returns:
        One advisory per reported vulnerability.

    Raises:
        ValueError: If the output is not JSON, or its schema version is not
            the one this script was written for.
    """
    data = json.loads(output)
    version = data.get("schema", {}).get("version")
    if version != _AUDIT_SCHEMA_VERSION:
        raise ValueError(
            f"Unsupported uv audit schema version {version!r}; expected {_AUDIT_SCHEMA_VERSION!r}"
        )
    advisories = set()
    for item in data.get("vulnerabilities", []):
        advisories.add(
            Advisory(
                id=item.get("display_id") or item["id"],
                package=item["dependency"]["name"],
            )
        )
    return advisories


def _join_ids(ids: list[str]) -> str:
    """Join advisory ids into a list for a sentence.

    Args:
        ids: One or more ids.

    Returns:
        ``A``, ``A and B``, or ``A, B and C``.
    """
    if len(ids) == 1:
        return ids[0]
    return f"{', '.join(ids[:-1])} and {ids[-1]}"


def _update_line(change: PackageChange, ids: list[str]) -> str:
    """Write the Security entry for one package the update changed.

    Args:
        change: The package and its versions before and after the update.
        ids: The advisories the update fixes in this package, sorted.

    Returns:
        The changelog line.
    """
    if change.old and change.new:
        text = f"Updates {change.name} from {change.old} to {change.new}"
    elif change.new:
        text = f"Adds {change.name} {change.new}"
    else:
        text = f"Removes {change.name} {change.old}"
    if ids:
        text += f" to fix {_join_ids(ids)}"
    return f"- {text}."


def _requirement_line(old: str, new: str) -> str:
    """Write the Security entry for a requirement whose locked version did not change.

    Args:
        old: The old requirement, or ``""`` when it was added.
        new: The new requirement, or ``""`` when it was removed.

    Returns:
        The changelog line.
    """
    if old and new:
        name = _requirement_name(new)
        return f"- Updates the {name} requirement from `{old}` to `{new}`."
    if new:
        return f"- Adds the requirement `{new}`."
    return f"- Removes the requirement `{old}`."


def release_section(
    version: str,
    day: date,
    updates: Iterable[PackageChange],
    fixed: Iterable[Advisory],
    requirements: Iterable[tuple[str, str]] = (),
) -> str:
    """Write the changelog section for a security release.

    The section has one Security entry per package the update changed. Each entry
    names the package's old and new version and the advisories the update fixes
    in it. A changed requirement whose locked version stayed the same gets an
    entry naming the old and new requirement. The section is never left empty,
    so a release is never held back for want of an entry.

    Args:
        version: The new version.
        day: The release date.
        updates: The packages to list: each one the update changed that reaches
            the package's users, or that has a fixed advisory.
        fixed: The vulnerabilities the update fixes.
        requirements: ``(old, new)`` for each changed ``[project]`` requirement
            whose package is not in ``updates``, with ``""`` for an added or
            removed requirement.

    Returns:
        The section, ending with a newline.

    Raises:
        ValueError: If a fixed advisory's package is not among ``updates``.
    """
    changes = sorted(updates, key=lambda change: normalize_name(change.name))
    entries = sorted(requirements, key=lambda pair: _requirement_name(pair[0] or pair[1]))
    ids: dict[str, list[str]] = {normalize_name(change.name): [] for change in changes}
    for advisory in sorted(fixed, key=lambda advisory: advisory.id):
        found = ids.get(normalize_name(advisory.package))
        if found is None:
            raise ValueError(
                f"{advisory.id} is fixed in {advisory.package}, but the lockfile shows no "
                "change for it"
            )
        found.append(advisory.id)
    lines = [f"## [{version}] - {day.isoformat()} - {_RELEASE_TITLE}", "", "### Security", ""]
    lines += [_update_line(change, ids[normalize_name(change.name)]) for change in changes]
    lines += [_requirement_line(old, new) for old, new in entries]
    if not changes and not entries:
        lines.append(_FALLBACK_LINE)
    lines.append("")
    return "\n".join(lines)


@dataclass
class _Changelog:
    """A changelog split into the parts the edits touch.

    Attributes:
        head: Every line up to and including the ``## [Unreleased]`` heading.
        body: The lines under ``[Unreleased]``, without surrounding blank lines.
        sections: ``(label, lines)`` for each release section, in order.
        links: The link reference lines at the bottom.
    """

    head: list[str]
    body: list[str]
    sections: list[tuple[str, list[str]]]
    links: list[str]

    def render(self) -> str:
        """Put the parts back together.

        Returns:
            The changelog text, ending with a newline.
        """
        lines = list(self.head)
        if self.body:
            lines += ["", *self.body]
        for _, block in self.sections:
            lines += ["", *block]
        if self.links:
            lines += ["", *self.links]
        return "\n".join(lines) + "\n"


def _trim(lines: list[str]) -> list[str]:
    """Drop blank lines from both ends.

    Args:
        lines: The lines.

    Returns:
        The lines without leading or trailing blank lines.
    """
    start, end = 0, len(lines)
    while start < end and not lines[start].strip():
        start += 1
    while end > start and not lines[end - 1].strip():
        end -= 1
    return lines[start:end]


def _parse_changelog(text: str) -> _Changelog:
    """Split a changelog into head, unreleased entries, sections and links.

    Args:
        text: Contents of ``CHANGELOG.md``.

    Returns:
        The parts.

    Raises:
        ValueError: If there is no ``## [Unreleased]`` heading.
    """
    lines = text.splitlines()
    links: list[str] = []
    while lines and (not lines[-1].strip() or _LINK_LINE.match(lines[-1])):
        line = lines.pop()
        if line.strip():
            links.insert(0, line)
    try:
        unreleased = lines.index(_UNRELEASED_HEADING)
    except ValueError:
        raise ValueError(f"No {_UNRELEASED_HEADING} heading in the changelog") from None
    head = lines[: unreleased + 1]
    rest = lines[unreleased + 1 :]
    body: list[str] = []
    sections: list[tuple[str, list[str]]] = []
    current: list[str] | None = None
    for line in rest:
        match = _SECTION_HEADING.match(line)
        if match:
            current = [line]
            sections.append((match.group("label"), current))
        elif current is None:
            body.append(line)
        else:
            current.append(line)
    return _Changelog(
        head=head,
        body=_trim(body),
        sections=[(label, _trim(block)) for label, block in sections],
        links=links,
    )


def _link_label(line: str) -> str:
    """Return the label of a link reference line.

    Args:
        line: A line such as ``[1.2.3]: https://...``.

    Returns:
        The label, such as ``1.2.3``.
    """
    return line[1 : line.index("]")]


def add_release(
    changelog: str, section: str, version: str, previous: str, repo: str, host: str
) -> str:
    """Add a release section below an empty ``[Unreleased]`` and update the links.

    Args:
        changelog: Contents of ``CHANGELOG.md`` on ``main``.
        section: The release section, from ``release_section``.
        version: The new version, such as ``1.2.4``.
        previous: The previous version, such as ``1.2.3``.
        repo: The repo as ``owner/name``.
        host: The repo's host, for the links.

    Returns:
        The updated changelog.

    Raises:
        ValueError: If ``[Unreleased]`` holds entries, or has no link line.
    """
    parsed = _parse_changelog(changelog)
    if parsed.body:
        raise ValueError("[Unreleased] must be empty on main")
    base = f"https://{host}/{repo}/compare"
    links: list[str] = []
    replaced = False
    for line in parsed.links:
        if _link_label(line) == "Unreleased":
            links.append(f"[Unreleased]: {base}/v{version}...HEAD")
            links.append(f"[{version}]: {base}/v{previous}...v{version}")
            replaced = True
        else:
            links.append(line)
    if not replaced:
        raise ValueError("No [Unreleased]: link line in the changelog")
    parsed.links = links
    parsed.sections.insert(0, (version, _trim(section.splitlines())))
    return parsed.render()


def merge_changelogs(develop: str, main: str, base: str) -> str:
    """Bring the release sections that ``main`` gained into ``develop``'s changelog.

    ``develop``'s ``[Unreleased]`` entries stay where they are, and the
    sections that ``main`` has and ``base`` lacks go right below them. The link
    lines are the union of both, with ``main``'s ``[Unreleased]`` link.

    Args:
        develop: ``CHANGELOG.md`` on ``develop``.
        main: ``CHANGELOG.md`` on ``main``.
        base: ``CHANGELOG.md`` at the merge base of the two.

    Returns:
        The merged changelog.
    """
    dev = _parse_changelog(develop)
    if not dev.body:
        return main
    main_parsed = _parse_changelog(main)
    known = {label for label, _ in _parse_changelog(base).sections}
    known |= {label for label, _ in dev.sections}
    gained = [(label, block) for label, block in main_parsed.sections if label not in known]
    dev.sections = gained + dev.sections
    links = list(main_parsed.links)
    present = {_link_label(line) for line in links}
    links += [line for line in dev.links if _link_label(line) not in present]
    dev.links = links
    return dev.render()


class GhError(Exception):
    """A ``gh`` command failed.

    Attributes:
        status: The HTTP status in ``gh``'s error text, or None when it shows none.
    """

    def __init__(self, message: str, status: int | None = None) -> None:
        """Keep the message and the HTTP status.

        Args:
            message: What ``gh`` said.
            status: The HTTP status, when known.
        """
        super().__init__(message)
        self.status = status


class Gh:
    """The ``gh`` command line tool, which reads its token from ``GH_TOKEN``."""

    def __init__(self, exe: str, host: str) -> None:
        """Remember where ``gh`` is and which host to ask.

        Args:
            exe: Path to the ``gh`` program.
            host: ``github.com`` or ``<org>.ghe.com``.
        """
        self.exe = exe
        self.host = host

    def run(self, *args: str, stdin: str | None = None) -> str:
        """Run ``gh`` and return what it printed.

        Args:
            *args: Arguments after ``gh``.
            stdin: Text to send on standard input.

        Returns:
            Standard output.

        Raises:
            GhError: When ``gh`` exits non-zero.
        """
        proc = subprocess.run(  # noqa: S603  (fixed argv list, no shell)
            [self.exe, *args], input=stdin, capture_output=True, text=True, check=False
        )
        if proc.returncode != 0:
            text = (proc.stderr or proc.stdout).strip()
            found = _HTTP_STATUS.search(text)
            raise GhError(text, int(found.group(1)) if found else None)
        return proc.stdout

    def _api(self, *args: str, stdin: str | None = None) -> str:
        """Run ``gh api`` against the repo's host. Without a host it asks github.com.

        Args:
            *args: Arguments after ``gh api``.
            stdin: Text to send on standard input.

        Returns:
            Standard output.

        Raises:
            GhError: When ``gh`` exits non-zero.
        """
        return self.run("api", "--hostname", self.host, *args, stdin=stdin)

    def api(self, method: str, path: str, body: Mapping[str, Any] | None = None) -> Any:
        """Call the GitHub API.

        Args:
            method: HTTP method.
            path: API path, such as ``/repos/o/r``.
            body: JSON body to send, if any.

        Returns:
            The decoded JSON reply, or None when the reply is empty.

        Raises:
            GhError: When the call fails; ``status`` holds the HTTP status.
        """
        args = ["-X", method, path]
        if body is not None:
            args += ["--input", "-"]
        out = self._api(*args, stdin=None if body is None else json.dumps(body))
        return json.loads(out) if out.strip() else None

    def graphql(self, query: str, variables: Mapping[str, Any]) -> Any:
        """Call the GitHub GraphQL API.

        Args:
            query: The GraphQL query or mutation.
            variables: Its variables.

        Returns:
            The decoded JSON reply.

        Raises:
            GhError: When the call fails.
        """
        body = json.dumps({"query": query, "variables": dict(variables)})
        return json.loads(self._api("graphql", "--input", "-", stdin=body))

    def api_list(self, path: str, key: str | None = None) -> list[Any]:
        """Read every page of a list endpoint.

        Args:
            path: API path of the list, with any query string.
            key: For an endpoint that wraps its list in an object, the name of the
                list in that object.

        Returns:
            The items of all pages, in order.

        Raises:
            GhError: When the call fails.
        """
        joiner = "&" if "?" in path else "?"
        out = self._api("--paginate", "--slurp", f"{path}{joiner}per_page=100")
        items: list[Any] = []
        for page in json.loads(out):
            items.extend(page[key] if key is not None else page)
        return items

    def raw(self, path: str) -> str:
        """Read a file's body through the contents API.

        Args:
            path: API path such as ``/repos/o/r/contents/uv.lock?ref=<sha>``.

        Returns:
            The file's text.

        Raises:
            GhError: When the call fails; ``status`` is 404 for a missing file.
        """
        return self._api("-H", "Accept: application/vnd.github.raw+json", path)


@dataclass(frozen=True)
class Selection:
    """What the select step decided.

    Attributes:
        pr: Number of the pull request to merge, or None when none qualifies.
        head_sha: Its last commit, or None.
        head_ref: Its branch name, or None.
        main_sha: The commit ``main`` is at.
        main_clean: Whether every commit on ``main`` since the last tag came from
            a Dependabot pull request.
        tag_version: A release version on ``main`` that has no tag yet, or None.
            Only filled on push and manual runs.
        merge_back: Whether ``main`` needs merging back into ``develop``.
        reason: A one-line explanation.
        stale_prs: Qualifying pull requests whose branch lacks the latest commit
            on ``main``. Only filled on push and manual runs.
        tag_sha: The commit to tag as ``tag_version``, or None.
        released: The version of a release this workflow made at ``main``'s
            commit, tagged yet or not, or None. ``prepare`` counts it as the last
            release, since the tag job may not have run yet.
    """

    pr: int | None
    head_sha: str | None
    head_ref: str | None
    main_sha: str
    main_clean: bool
    tag_version: str | None
    merge_back: bool
    reason: str
    stale_prs: tuple[int, ...] = ()
    tag_sha: str | None = None
    released: str | None = None

    def outputs(self) -> dict[str, str]:
        """Write the fields as strings for ``$GITHUB_OUTPUT``.

        Returns:
            Field name -> text. None becomes ``""``, booleans ``true`` or
            ``false``, and line breaks in the reason become spaces.
        """

        def text(value: object) -> str:
            """Write one field as a ``$GITHUB_OUTPUT`` value.

            Args:
                value: The field's value.

            Returns:
                The text, on one line.
            """
            if value is None:
                return ""
            if isinstance(value, bool):
                return "true" if value else "false"
            return " ".join(str(value).splitlines())

        return {
            "pr": text(self.pr),
            "head_sha": text(self.head_sha),
            "head_ref": text(self.head_ref),
            "main_sha": text(self.main_sha),
            "main_clean": text(self.main_clean),
            "tag_version": text(self.tag_version),
            "merge_back": text(self.merge_back),
            "reason": text(self.reason),
            "stale_prs": " ".join(str(number) for number in self.stale_prs),
            "tag_sha": text(self.tag_sha),
            "released": text(self.released),
        }


def _git(git_dir: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    """Run git in a directory.

    Args:
        git_dir: The checkout.
        *args: Arguments after ``git``.
        check: Raise when git exits non-zero.

    Returns:
        The finished process, with text output.
    """
    return subprocess.run(  # noqa: S603  (fixed argv list, no shell)
        [shutil.which("git") or "git", "-C", str(git_dir), *args],
        capture_output=True,
        text=True,
        check=check,
    )


def _git_show(git_dir: Path, rev: str, path: str) -> str | None:
    """Read a file at a commit.

    Args:
        git_dir: The checkout.
        rev: The commit.
        path: The file's path in the repo.

    Returns:
        The file's text, or None when the commit or file does not exist.
    """
    proc = _git(git_dir, "show", f"{rev}:{path}", check=False)
    return proc.stdout if proc.returncode == 0 else None


def normalize_name(name: str) -> str:
    """Write a project name the way ``uv.lock`` does (PEP 503).

    Args:
        name: A name such as ``My_Project``.

    Returns:
        Lower case, with each run of ``-``, ``_`` and ``.`` replaced by ``-``.
    """
    return _NAME_RUNS.sub("-", name).lower()


def _project_table(pyproject_text: str | None) -> dict[str, Any]:
    """Read the ``[project]`` table.

    Args:
        pyproject_text: Contents of ``pyproject.toml``, or None.

    Returns:
        The table, empty when there is none.
    """
    if pyproject_text is None:
        return {}
    table = tomllib.loads(pyproject_text).get("project", {})
    return dict(table) if isinstance(table, dict) else {}


def _project_name(git_dir: Path) -> str:
    """Read the project's name from ``main``'s ``pyproject.toml``.

    Args:
        git_dir: A checkout of ``main``.

    Returns:
        The name, normalized as ``uv.lock`` writes it.

    Raises:
        ValueError: If ``[project].name`` is missing.
    """
    name = _project_table(_git_show(git_dir, "HEAD", "pyproject.toml")).get("name")
    if not isinstance(name, str):
        raise ValueError("pyproject.toml on main has no [project].name")
    return normalize_name(name)


def _project_version(git_dir: Path, rev: str) -> str | None:
    """Read ``[project].version`` at a commit.

    Args:
        git_dir: A checkout of ``main``.
        rev: The commit.

    Returns:
        The version, or None when the commit has none.
    """
    version = _project_table(_git_show(git_dir, rev, "pyproject.toml")).get("version")
    return version if isinstance(version, str) else None


def _dependabot_files(
    gh: Gh, repo: str, commits: Sequence[Mapping[str, Any]], expected: int
) -> set[str] | None:
    """List the files that Dependabot's own commits on a pull request change.

    Args:
        gh: GitHub.
        repo: ``owner/name``.
        commits: The pull request's commits, as GitHub's REST list shows them.
        expected: The number of commits the pull request has, as GitHub counts them.

    Returns:
        The file names, or None when GitHub cut a list short: the commit list
        (it holds at most 250) or one commit's file list.
    """
    if len(commits) != expected or len(commits) >= _COMMIT_LIST_LIMIT:
        return None
    files: set[str] = set()
    for commit in commits:
        if (commit.get("author") or {}).get("login") != DEPENDABOT:
            continue
        detail = gh.api("GET", f"/repos/{repo}/commits/{commit['sha']}")
        listed = detail.get("files", [])
        if len(listed) >= _COMMIT_FILE_LIMIT:
            return None
        files.update(_touched_names(listed))
    return files


def why_not(gh: Gh, repo: str, pr: Mapping[str, Any], git_dir: Path, project: str) -> str | None:
    """Say why a pull request must wait for the maintainer.

    Args:
        gh: GitHub.
        repo: ``owner/name``.
        pr: The pull request, as ``GET /repos/{repo}/pulls/{number}`` shows it. A
            list of pull requests leaves out the commit count this needs.
        git_dir: A checkout of ``main``.
        project: The project's own name as ``uv.lock`` writes it.

    Returns:
        None when the pull request qualifies, else the reason.
    """
    if pr.get("state") != "open":
        return "it is not open"
    if pr["user"]["login"] != DEPENDABOT:
        return "not opened by Dependabot"
    if pr["base"]["ref"] != _MAIN:
        return f"does not target {_MAIN}"
    if pr["head"]["ref"].startswith(_ACTIONS_PREFIX):
        return "GitHub Actions updates wait for the maintainer"
    if pr.get("draft"):
        return "it is a draft"
    commits = gh.api_list(f"/repos/{repo}/pulls/{pr['number']}/commits")
    files = _dependabot_files(gh, repo, commits, int(pr["commits"]))
    if files is None:
        return "GitHub's list of its commits or files is cut short, so it cannot be checked"
    # A person cannot have a [bot] login; other bots still fail verify_commits.
    people = sorted(
        {
            login if isinstance(login, str) else "unknown"
            for login in ((commit.get("author") or {}).get("login") for commit in commits)
            if not (isinstance(login, str) and login.endswith("[bot]"))
        }
    )
    if people:
        return f"a person pushed commits to it ({', '.join(people)})"
    outside = sorted(files - ALLOWED_DEPENDABOT_FILES)
    if outside:
        return f"Dependabot changed files other than pyproject.toml and uv.lock: {outside}"
    main_lock = _git_show(git_dir, "HEAD", "uv.lock")
    if main_lock is None:
        raise ValueError("main has no uv.lock")
    try:
        head_lock = gh.raw(f"/repos/{repo}/contents/uv.lock?ref={pr['head']['sha']}")
    except GhError as error:
        if error.status == 404:
            return "uv.lock cannot be read on the pull request"
        raise
    main_sets = lock_version_sets(main_lock)
    head_sets = lock_version_sets(head_lock)
    reviewed = sorted(n for n in REVIEWED_BY_A_PERSON if main_sets.get(n) != head_sets.get(n))
    if reviewed:
        return f"a person reviews every version of: {', '.join(reviewed)}"
    repeated = sorted(
        name
        for name in main_sets.keys() | head_sets.keys()
        if name != project
        and main_sets.get(name) != head_sets.get(name)
        and max(len(main_sets.get(name, ())), len(head_sets.get(name, ()))) > 1
    )
    if repeated:
        return f"packages with several versions changed, so they wait: {', '.join(repeated)}"
    majors = []
    for change in lock_changes(main_lock, head_lock, skip=project):
        if change.old is None or change.new is None:
            continue
        try:
            major = is_major(change.old, change.new)
        except ValueError:
            major = True
        if major:
            majors.append(f"{change.name} {change.old} -> {change.new}")
    if majors:
        return f"major updates wait for the maintainer: {', '.join(majors)}"
    return None


def dependabot_pr_for(gh: Gh, repo: str, sha: str) -> int | None:
    """Find the Dependabot pull request that GitHub says a commit on ``main`` came from.

    Commit author names are never trusted; anyone who can push can fake them.

    Args:
        gh: GitHub.
        repo: ``owner/name``.
        sha: The commit.

    Returns:
        The pull request's number, or None when no merged Dependabot pull
        request into ``main`` holds the commit.
    """
    for pr in gh.api_list(f"/repos/{repo}/commits/{sha}/pulls"):
        if (
            pr["user"]["login"] == DEPENDABOT
            and pr["base"]["ref"] == _MAIN
            and pr.get("merged_at") is not None
        ):
            return int(pr["number"])
    return None


def main_clean_since(gh: Gh, repo: str, tag: str | None, main_sha: str, git_dir: Path) -> bool:
    """Say whether every commit on ``main`` since a tag came from a Dependabot pull request.

    Args:
        gh: GitHub.
        repo: ``owner/name``.
        tag: The last release tag, or None when there is none.
        main_sha: The commit ``main`` is at.
        git_dir: A checkout of ``main`` with its history and tags.

    Returns:
        True if so. False when there is no tag to measure from.
    """
    if tag is None:
        return False
    commits = _git(git_dir, "rev-list", f"{tag}..{main_sha}").stdout.split()
    return all(dependabot_pr_for(gh, repo, sha) is not None for sha in commits)


def _last_tag(git_dir: Path, sha: str) -> str | None:
    """Find the newest release tag at or before a commit.

    Args:
        git_dir: A checkout with its tags.
        sha: The commit.

    Returns:
        The tag, or None when there is none or the newest one is not of the form
        ``vMAJOR.MINOR.PATCH``.
    """
    proc = _git(
        git_dir, "describe", "--tags", "--abbrev=0", "--match", _TAG_PATTERN, sha, check=False
    )
    tag = proc.stdout.strip() if proc.returncode == 0 else ""
    return tag if _TAG.fullmatch(tag) else None


def _version_change(git_dir: Path, sha: str) -> str | None:
    """Read the version a commit sets, when it differs from its first parent's.

    Args:
        git_dir: A checkout of ``main``.
        sha: The commit.

    Returns:
        The version, or None when it is unchanged, missing, or not ``X.Y.Z`` (the
        workflow only makes ``X.Y.Z``).
    """
    version = _project_version(git_dir, sha)
    if version is None or _PLAN_VERSION.fullmatch(version) is None:
        return None
    return None if version == _project_version(git_dir, f"{sha}^") else version


def _untagged_release(gh: Gh, repo: str, git_dir: Path, main_sha: str) -> tuple[str, str] | None:
    """Find a release this workflow made on ``main`` whose tag is missing.

    It looks back along ``main``'s first parents, since the last tag, for the
    newest commit that changes the version. So a tag missed earlier (a failed
    run, say) is made by a later run, until a newer release comes.

    Args:
        gh: GitHub.
        repo: ``owner/name``.
        git_dir: A checkout of ``main`` with its history and tags.
        main_sha: The commit ``main`` is at.

    Returns:
        The version and the commit to tag, or None when the newest version change
        has a tag or did not come from a Dependabot pull request.
    """
    tag = _last_tag(git_dir, main_sha)
    if tag is None:
        return None
    history = _git(git_dir, "rev-list", "--first-parent", f"{tag}..{main_sha}").stdout.split()
    for sha in history:
        version = _version_change(git_dir, sha)
        if version is None:
            continue
        if _git(git_dir, "tag", "-l", f"v{version}").stdout.strip():
            return None
        return (version, sha) if dependabot_pr_for(gh, repo, sha) is not None else None
    return None


def _wants_merge_back(gh: Gh, repo: str, git_dir: Path, main_sha: str) -> bool:
    """Say whether ``main`` must be merged back into ``develop``.

    Args:
        gh: GitHub.
        repo: ``owner/name``.
        git_dir: A checkout of ``main`` with the remote branches.
        main_sha: The commit ``main`` is at.

    Returns:
        True if ``develop`` lacks ``main`` (or does not exist) and no merge-back
        pull request is open.
    """
    ref = f"refs/remotes/origin/{_DEVELOP}"
    if _git(git_dir, "rev-parse", "--verify", "--quiet", ref, check=False).returncode == 0:
        ancestor = _git(git_dir, "merge-base", "--is-ancestor", main_sha, ref, check=False)
        if ancestor.returncode == 0:
            return False
        if ancestor.returncode != 1:
            raise subprocess.CalledProcessError(
                ancestor.returncode, ancestor.args, ancestor.stdout, ancestor.stderr
            )
    open_prs = gh.api_list(f"/repos/{repo}/pulls?base={_DEVELOP}&state=open")
    return not any(
        pr["head"]["ref"].startswith(_MERGE_BACK_PREFIX)
        and (pr["head"].get("repo") or {}).get("full_name") == repo
        for pr in open_prs
    )


def select(
    gh: Gh, repo: str, event_name: str, event: Mapping[str, Any], git_dir: Path
) -> Selection:
    """Decide which pull request to work on, and what else ``main`` needs.

    Args:
        gh: GitHub.
        repo: ``owner/name``.
        event_name: ``pull_request_target``, ``push`` or ``workflow_dispatch``.
        event: The event payload.
        git_dir: A checkout of ``main`` with full history and tags.

    Returns:
        The decision.

    Raises:
        ValueError: If the event is not one of the three.
    """
    if event_name not in {"pull_request_target", "push", "workflow_dispatch"}:
        raise ValueError(f"Unsupported event {event_name!r}")
    main_sha = _git(git_dir, "rev-parse", "HEAD").stdout.strip()
    project = _project_name(git_dir)
    clean = main_clean_since(gh, repo, _last_tag(git_dir, main_sha), main_sha, git_dir)
    from_dependabot = dependabot_pr_for(gh, repo, main_sha) is not None
    released = _version_change(git_dir, main_sha) if from_dependabot else None
    untagged: tuple[str, str] | None = None
    merge_back = False
    if event_name != "pull_request_target":
        untagged = _untagged_release(gh, repo, git_dir, main_sha)
        merge_back = from_dependabot and _wants_merge_back(gh, repo, git_dir, main_sha)
    tag_version, tag_sha = untagged or (None, None)
    if event_name == "pull_request_target":
        numbers = [int(event["pull_request"]["number"])]
    else:
        listed = gh.api_list(
            f"/repos/{repo}/pulls?base={_MAIN}&state=open&sort=created&direction=asc"
        )
        numbers = [int(item["number"]) for item in listed]
    waiting: list[str] = []
    stale: list[int] = []
    chosen: Mapping[str, Any] | None = None
    for number in numbers:
        # A list item lacks the commit count, and the event's copy may be out of date.
        pr = gh.api("GET", f"/repos/{repo}/pulls/{number}")
        reason = why_not(gh, repo, pr, git_dir, project)
        if reason is not None:
            waiting.append(f"#{pr['number']} waits: {reason}")
            continue
        if event_name != "pull_request_target":
            compared = gh.api("GET", f"/repos/{repo}/compare/{main_sha}...{pr['head']['sha']}")
            if compared["behind_by"] > 0:
                stale.append(int(pr["number"]))
                waiting.append(f"#{pr['number']} needs main merged into it")
                continue
        if chosen is None:
            chosen = pr
            if event_name == "pull_request_target":
                break
    stale_prs = tuple(stale)
    if chosen is None:
        return Selection(
            pr=None,
            head_sha=None,
            head_ref=None,
            main_sha=main_sha,
            main_clean=clean,
            tag_version=tag_version,
            merge_back=merge_back,
            reason="; ".join(waiting) or "no open pull request into main",
            stale_prs=stale_prs,
            tag_sha=tag_sha,
            released=released,
        )
    return Selection(
        pr=int(chosen["number"]),
        head_sha=chosen["head"]["sha"],
        head_ref=chosen["head"]["ref"],
        main_sha=main_sha,
        main_clean=clean,
        tag_version=tag_version,
        merge_back=merge_back,
        reason=f"pull request #{chosen['number']} qualifies",
        stale_prs=stale_prs,
        tag_sha=tag_sha,
        released=released,
    )


@dataclass(frozen=True)
class Plan:
    """What the publish step must do for one pull request.

    Attributes:
        pr: The pull request's number.
        head_sha: The pull request's last commit, which the plan was made for.
        main_sha: The commit ``main`` was at when the plan was made.
        head_ref: The pull request's branch name.
        action: ``merge_main`` (merge ``main`` into the branch), ``commit_release``
            (push the release commit), ``merge`` or ``wait``.
        release: Whether the merge is a release.
        version: The version to release, or None when there is no release.
        reason: A one-line explanation.
    """

    pr: int
    head_sha: str
    main_sha: str
    head_ref: str
    action: str
    release: bool
    version: str | None
    reason: str

    def to_json(self) -> str:
        """Write the plan as JSON.

        Returns:
            The JSON text.
        """
        return json.dumps(asdict(self), indent=2, sort_keys=True) + "\n"

    @classmethod
    def from_json(cls, text: str) -> Plan:
        """Read a plan, checking every field, since the reader acts on it with a token.

        Args:
            text: JSON written by ``to_json``.

        Returns:
            The plan.

        Raises:
            ValueError: If the text is not a plan, or a field has an unacceptable value.
        """
        data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError("A plan must be a JSON object")
        pr = data.get("pr")
        if isinstance(pr, bool) or not isinstance(pr, int) or pr < 1:
            raise ValueError(f"Bad pull request number: {pr!r}")
        head_sha = data.get("head_sha")
        if not isinstance(head_sha, str) or _SHA.fullmatch(head_sha) is None:
            raise ValueError(f"Bad head_sha: {head_sha!r}")
        main_sha = data.get("main_sha")
        if not isinstance(main_sha, str) or _SHA.fullmatch(main_sha) is None:
            raise ValueError(f"Bad main_sha: {main_sha!r}")
        head_ref = data.get("head_ref")
        if (
            not isinstance(head_ref, str)
            or _HEAD_REF.fullmatch(head_ref) is None
            or ".." in head_ref
        ):
            raise ValueError(f"Bad head_ref: {head_ref!r}")
        action = data.get("action")
        if action not in _PLAN_ACTIONS:
            raise ValueError(f"Unknown action: {action!r}")
        release = data.get("release")
        if not isinstance(release, bool):
            raise ValueError(f"Bad release flag: {release!r}")
        version = data.get("version")
        if version is not None and (
            not isinstance(version, str) or _PLAN_VERSION.fullmatch(version) is None
        ):
            raise ValueError(f"Bad version: {version!r}")
        if release != (version is not None):
            raise ValueError("Bad plan: a release has a version, and only a release does")
        if action == "commit_release" and not release:
            raise ValueError("Bad plan: commit_release needs a release")
        if action in {"wait", "merge_main"} and release:
            raise ValueError(f"Bad plan: {action} cannot be a release")
        reason = data.get("reason")
        if not isinstance(reason, str):
            raise ValueError(f"Bad reason: {reason!r}")
        return cls(
            pr=pr,
            head_sha=head_sha,
            main_sha=main_sha,
            head_ref=head_ref,
            action=action,
            release=release,
            version=version,
            reason=reason,
        )


def _run_uv(project_dir: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Run ``uv`` in a project directory.

    Args:
        project_dir: The directory to run in.
        *args: Arguments after ``uv``.

    Returns:
        The finished process, with text output.
    """
    return subprocess.run(  # noqa: S603  (fixed argv list, no shell)
        [shutil.which("uv") or "uv", *args],
        cwd=project_dir,
        capture_output=True,
        text=True,
        check=False,
    )


def uv_audit(project_dir: Path) -> str:
    """Run ``uv audit`` on a project's lockfile.

    Exit code 0 (nothing found) and 1 (something found) are both normal.

    Args:
        project_dir: A checkout holding ``uv.lock``.

    Returns:
        The JSON that ``uv audit`` printed.

    Raises:
        RuntimeError: If ``uv audit`` fails in any other way.
    """
    proc = _run_uv(project_dir, "audit", "--frozen", "--no-build", "--output-format", "json")
    if proc.returncode not in {0, 1}:
        raise RuntimeError(f"uv audit failed ({proc.returncode}): {proc.stderr.strip()}")
    return proc.stdout


def _image_packages(project_dir: Path) -> str:
    """List what a container image built from a checkout would install.

    The flags mirror the Dockerfile's ``uv sync --no-dev --no-editable``.

    Args:
        project_dir: A checkout holding ``uv.lock``.

    Returns:
        The output of ``uv export``.

    Raises:
        RuntimeError: If ``uv export`` fails.
    """
    proc = _run_uv(project_dir, "export", *_EXPORT_FLAGS)
    if proc.returncode != 0:
        raise RuntimeError(f"uv export failed ({proc.returncode}): {proc.stderr.strip()}")
    return proc.stdout


def _image_names(project_dir: Path) -> set[str]:
    """List the names of the packages a container image built from a checkout would install.

    Args:
        project_dir: A checkout holding ``uv.lock``.

    Returns:
        The package names, normalized.

    Raises:
        RuntimeError: If ``uv export`` fails.
    """
    return {
        _requirement_name(line)
        for line in _image_packages(project_dir).splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }


def _requirement_name(requirement: str) -> str:
    """Read the package name that starts a requirement.

    Args:
        requirement: A string such as ``Foo_Bar>=1; python_version > "3.9"``.

    Returns:
        The name, normalized.
    """
    match = _REQUIREMENT_NAME.match(requirement.strip())
    return normalize_name(match.group(0) if match else requirement.strip())


def changed_requirements(old_pyproject: str, new_pyproject: str) -> list[tuple[str, str, str]]:
    """List the requirements that differ between two ``pyproject.toml`` files.

    Requirements are paired by package name within each group.

    Args:
        old_pyproject: Contents of the old file.
        new_pyproject: Contents of the new file.

    Returns:
        ``(group, old, new)`` for each change, with ``""`` for an added or removed
        requirement. Groups are as in ``project_requirements``.
    """
    old = project_requirements(old_pyproject)
    new = project_requirements(new_pyproject)
    changes: list[tuple[str, str, str]] = []
    for group in [*old, *(name for name in new if name not in old)]:
        olds: dict[str, list[str]] = {}
        news: dict[str, list[str]] = {}
        for store, requirements in ((olds, old.get(group, ())), (news, new.get(group, ()))):
            for requirement in requirements:
                store.setdefault(_requirement_name(requirement), []).append(requirement)
        for name in sorted(olds.keys() | news.keys()):
            before, after = olds.get(name, []), news.get(name, [])
            if before == after:
                continue
            for was, now in zip_longest(before, after, fillvalue=""):
                changes.append((group, was, now))
    return changes


def needs_release(main_dir: Path, pr_dir: Path, *, container: bool) -> bool:
    """Say whether a pull request's update reaches the people or jobs that use the package.

    Args:
        main_dir: A checkout of ``main``.
        pr_dir: A checkout of the pull request's head.
        container: Whether the project ships a container image.

    Returns:
        With a container, True if the packages in the image differ. Otherwise True
        if a requirement in ``[project]`` differs.
    """
    if container:
        return _image_packages(main_dir) != _image_packages(pr_dir)
    return bool(
        changed_requirements(
            (main_dir / "pyproject.toml").read_text(encoding="utf-8"),
            (pr_dir / "pyproject.toml").read_text(encoding="utf-8"),
        )
    )


def _earlier_date(changelog: str, version: str) -> date | None:
    """Find the date of a security section a changelog already holds for a version.

    Args:
        changelog: Contents of ``CHANGELOG.md``.
        version: The version.

    Returns:
        The section's date, or None when there is no such section.
    """
    pattern = (
        rf"^## \[{re.escape(version)}\] - (\d{{4}}-\d{{2}}-\d{{2}}) - {re.escape(_RELEASE_TITLE)}$"
    )
    match = re.search(pattern, changelog, re.MULTILINE)
    return date.fromisoformat(match.group(1)) if match else None


def _desired_files(
    main_dir: Path,
    pr_dir: Path,
    *,
    project: str,
    version: str,
    previous: str,
    repo: str,
    host: str,
    today: date,
    run_audit: Callable[[Path], str],
    container: bool,
) -> dict[str, str]:
    """Build the three files the release commit must hold.

    Args:
        main_dir: A checkout of ``main``.
        pr_dir: A checkout of the pull request's head, which holds ``main``.
        project: The project's name as ``uv.lock`` writes it.
        version: The version to release.
        previous: The last released version.
        repo: ``owner/name``.
        host: The repo's host, for the changelog's links.
        today: The date to use, unless the head's changelog already has this
            version's section.
        run_audit: Runs ``uv audit`` in a directory and returns its output.
        container: Whether the project ships a container image. The changelog
            then lists the changed packages in the image, in place of the
            packages whose ``[project]`` requirement changed.

    Returns:
        File name -> contents, for each of ``RELEASE_FILES``.

    Raises:
        ValueError: If a fixed vulnerability's package is not among the lockfile's
            changes.
    """
    main_lock = (main_dir / "uv.lock").read_text(encoding="utf-8")
    head_lock = (pr_dir / "uv.lock").read_text(encoding="utf-8")
    head_pyproject = (pr_dir / "pyproject.toml").read_text(encoding="utf-8")
    main_changelog = (main_dir / "CHANGELOG.md").read_text(encoding="utf-8")
    head_changelog = (pr_dir / "CHANGELOG.md").read_text(encoding="utf-8")
    fixed = parse_audit(run_audit(main_dir)) - parse_audit(run_audit(pr_dir))
    listed = {normalize_name(advisory.package) for advisory in fixed}
    changed: list[tuple[str, str, str]] = []
    if container:
        listed |= _image_names(main_dir) | _image_names(pr_dir)
    else:
        changed = changed_requirements(
            (main_dir / "pyproject.toml").read_text(encoding="utf-8"), head_pyproject
        )
        listed |= {_requirement_name(old or new) for _, old, new in changed}
    updates = [
        change
        for change in lock_changes(main_lock, head_lock, skip=project)
        if normalize_name(change.name) in listed
    ]
    in_lock = {normalize_name(change.name) for change in updates}
    requirements = [
        (old, new) for _, old, new in changed if _requirement_name(old or new) not in in_lock
    ]
    day = _earlier_date(head_changelog, version) or today
    section = release_section(version, day, updates, fixed, requirements)
    return {
        "pyproject.toml": set_project_version(head_pyproject, version),
        "uv.lock": set_lock_version(head_lock, project, version),
        "CHANGELOG.md": add_release(main_changelog, section, version, previous, repo, host),
    }


def prepare(
    main_dir: Path,
    pr_dir: Path,
    out_dir: Path,
    *,
    pr: int,
    head_sha: str,
    main_sha: str,
    head_ref: str,
    main_clean: bool,
    autorelease: bool,
    container: bool,
    repo: str,
    host: str,
    today: date,
    run_audit: Callable[[Path], str] | None = None,
    released: str | None = None,
) -> Plan:
    """Decide what to do for a pull request, and write the plan.

    ``plan.json`` goes into ``out_dir``. When the plan is ``commit_release``, so do
    the three ``RELEASE_FILES`` the release commit must hold.

    Args:
        main_dir: A checkout of ``main`` with its tags.
        pr_dir: A checkout of the pull request's head, with ``main``'s history.
        out_dir: Where to write the results.
        pr: The pull request's number.
        head_sha: Its last commit; ``pr_dir`` must be at it.
        main_sha: The commit ``main_clean`` was worked out at; ``main_dir`` must be at it.
        head_ref: Its branch name.
        main_clean: Whether every commit on ``main`` since the last tag came from
            a Dependabot pull request.
        autorelease: Whether the project releases security fixes.
        container: Whether the project ships a container image.
        repo: ``owner/name``.
        host: The repo's host, for the changelog's links.
        today: The release date for a new release section.
        run_audit: Runs ``uv audit`` in a directory and returns its output; the
            real ``uv audit`` when None.
        released: The version of a release this workflow made at ``main_sha``
            (``Selection.released``), or None. It counts as the last release,
            since its tag may not exist yet.

    Returns:
        The plan.

    Raises:
        RuntimeError: If ``uv`` fails.
        ValueError: If a checkout is not at the commit it was said to be at, a
            file cannot be read as expected, or ``released`` is not ``X.Y.Z``.
        subprocess.CalledProcessError: If git fails unexpectedly.
    """
    if released is not None and _PLAN_VERSION.fullmatch(released) is None:
        raise ValueError(f"Bad release version: {released!r}")
    out_dir.mkdir(parents=True, exist_ok=True)
    for stale in ("plan.json", *RELEASE_FILES):
        (out_dir / stale).unlink(missing_ok=True)
    plan = _decide(
        main_dir,
        pr_dir,
        out_dir,
        pr=pr,
        head_sha=head_sha,
        main_sha=main_sha,
        head_ref=head_ref,
        main_clean=main_clean,
        autorelease=autorelease,
        container=container,
        repo=repo,
        host=host,
        today=today,
        run_audit=run_audit or uv_audit,
        released=released,
    )
    (out_dir / "plan.json").write_text(plan.to_json(), encoding="utf-8", newline="\n")
    return plan


def _decide(
    main_dir: Path,
    pr_dir: Path,
    out_dir: Path,
    *,
    pr: int,
    head_sha: str,
    main_sha: str,
    head_ref: str,
    main_clean: bool,
    autorelease: bool,
    container: bool,
    repo: str,
    host: str,
    today: date,
    run_audit: Callable[[Path], str],
    released: str | None,
) -> Plan:
    """Work out the plan for ``prepare``, writing the release files when it needs them.

    Args:
        main_dir: A checkout of ``main`` with its tags.
        pr_dir: A checkout of the pull request's head.
        out_dir: Where the release files go.
        pr: The pull request's number.
        head_sha: Its last commit.
        main_sha: The commit ``main`` must be at.
        head_ref: Its branch name.
        main_clean: Whether ``main`` holds only Dependabot commits since the last tag.
        autorelease: Whether the project releases security fixes.
        container: Whether the project ships a container image.
        repo: ``owner/name``.
        host: The repo's host, for the changelog's links.
        today: The release date for a new release section.
        run_audit: Runs ``uv audit``.
        released: A release this workflow made at ``main_sha``, or None.

    Returns:
        The plan.

    Raises:
        ValueError: If a checkout is not at the commit it was said to be at.
        subprocess.CalledProcessError: If git fails unexpectedly.
    """
    if _git(main_dir, "rev-parse", "HEAD").stdout.strip() != main_sha:
        raise ValueError(f"The main checkout is not at {main_sha}")
    if _git(pr_dir, "rev-parse", "HEAD").stdout.strip() != head_sha:
        raise ValueError(f"The pull request checkout is not at {head_sha}")

    def plan(action: str, reason: str, version: str | None = None) -> Plan:
        """Make the plan for this pull request.

        Args:
            action: One of ``_PLAN_ACTIONS``.
            reason: Why, for the log and a comment; its line breaks become spaces.
            version: The release's version, or None when there is no release.

        Returns:
            The plan.
        """
        return Plan(
            pr=pr,
            head_sha=head_sha,
            main_sha=main_sha,
            head_ref=head_ref,
            action=action,
            release=version is not None,
            version=version,
            reason=" ".join(reason.split()),
        )

    ancestor = _git(pr_dir, "merge-base", "--is-ancestor", main_sha, head_sha, check=False)
    if ancestor.returncode == 1:
        return plan("merge_main", "the branch lacks the latest main")
    if ancestor.returncode != 0:
        raise subprocess.CalledProcessError(
            ancestor.returncode, ancestor.args, ancestor.stdout, ancestor.stderr
        )
    on_main = _project_version(main_dir, "HEAD")
    bumped = _project_version(pr_dir, "HEAD") != on_main
    if not autorelease or not needs_release(main_dir, pr_dir, container=container):
        if bumped:
            return plan("wait", "the pull request carries a version bump but needs no release")
        if not autorelease:
            return plan("merge", "releases are off for this project")
        return plan("merge", "the update does not reach users")
    tag = _last_tag(main_dir, main_sha)
    # A release this workflow just made at main counts, whether its tag exists yet or not.
    last_tag = f"v{released}" if released is not None else tag
    if last_tag is None:
        return plan("wait", "there is no release tag on main, so it cannot release")
    version = next_patch(last_tag)
    last = last_tag[1:]
    if on_main != last:
        return plan(
            "wait",
            f"main is at version {on_main} but the last tag is {last_tag}; release by hand first",
        )
    if not main_clean:
        return plan(
            "wait",
            "main holds commits since the last release that did not come from Dependabot; "
            "release by hand first",
        )
    files = _desired_files(
        main_dir,
        pr_dir,
        project=_project_name(main_dir),
        version=version,
        previous=last,
        repo=repo,
        host=host,
        today=today,
        run_audit=run_audit,
        container=container,
    )
    if all((pr_dir / name).read_bytes() == files[name].encode("utf-8") for name in RELEASE_FILES):
        return plan("merge", "the release commit is in", version)
    for name in RELEASE_FILES:
        (out_dir / name).write_text(files[name], encoding="utf-8", newline="\n")
    return plan("commit_release", "the release commit is needed", version)


# Only a check run that GitHub Actions wrote counts; another app could post one of that name.
_CHECK_APP = "github-actions"
_FAILURE_AUTHOR = "github-actions[bot]"
_RELEASE_SCRIPTS = frozenset({"build", "pre_tag", "post_tag"})
_APP_SLUG = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*")
_FAILURE_TITLE = "Security auto-merge failed"
_COMMENT_MARKER = "<!-- security-merge:{key} -->"
_COMMITS_QUERY = """\
query($owner: String!, $name: String!, $number: Int!, $after: String) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $number) {
      commits(first: 100, after: $after) {
        totalCount
        pageInfo { hasNextPage endCursor }
        nodes {
          commit {
            oid
            signature { isValid wasSignedByGitHub }
          }
        }
      }
    }
  }
}
"""
_CREATE_COMMIT = """\
mutation($input: CreateCommitOnBranchInput!) {
  createCommitOnBranch(input: $input) { commit { oid } }
}
"""
# The subject of the App's release commit starts with this; its revert commit names the
# commit it undoes, as ``git revert`` does.
_RELEASE_SUBJECT = "Release v"
_REVERTS = re.compile(r"^This reverts commit ([0-9a-f]{40})\.", re.MULTILINE)
# A git credential helper that reads the token from the environment when git asks,
# so the token never appears in a command line or a file.
_CREDENTIAL_HELPER = "!f() { echo username=x-access-token; echo password=$GH_TOKEN; }; f"


class ReleaseError(Exception):
    """A release step refused to go on, or found something wrong."""


class Superseded(ReleaseError):
    """The plan is out of date, and the run the change started takes over."""


class MainMoved(Superseded):
    """``main`` is not where the plan was made, so the push run takes over."""


class HeadMoved(Superseded):
    """The pull request's head is not where the plan was made."""


class PullRequestClosed(Superseded):
    """The pull request was merged or closed since the plan was made."""


def wait_for_check(
    gh: Gh,
    repo: str,
    sha: str,
    *,
    name: str = CHECK_NAME,
    timeout: float = 1800,
    interval: float = 30,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """Wait until the check on a commit has passed.

    Args:
        gh: GitHub.
        repo: ``owner/name``.
        sha: The commit.
        name: The check's name.
        timeout: Seconds to wait at most.
        interval: Seconds between looks.
        clock: Tells the time in seconds; replaced in tests.
        sleep: Waits for some seconds; replaced in tests.

    Only check runs written by GitHub Actions count.

    Raises:
        ReleaseError: If a run of the check ended without success, or the time
            ran out before at least one run had finished well.
    """
    path = f"/repos/{repo}/commits/{sha}/check-runs?check_name={quote(name)}"
    deadline = clock() + timeout
    while True:
        runs = [
            run
            for run in gh.api_list(path, key="check_runs")
            if run.get("name") == name and (run.get("app") or {}).get("slug") == _CHECK_APP
        ]
        for run in runs:
            if run.get("status") == "completed" and run.get("conclusion") != "success":
                raise ReleaseError(
                    f"The {name!r} check on {sha} ended with {run.get('conclusion')}"
                )
        if runs and all(run.get("status") == "completed" for run in runs):
            return
        if clock() >= deadline:
            raise ReleaseError(
                f"Timed out after {timeout:.0f} seconds waiting for {name!r} on {sha}"
            )
        sleep(interval)


def _pull_request_commits(gh: Gh, repo: str, pr: int) -> list[Mapping[str, Any]]:
    """Read every commit's signature of a pull request through GraphQL.

    Args:
        gh: GitHub.
        repo: ``owner/name``.
        pr: The pull request.

    Returns:
        The commits, as GitHub's ``commit`` objects (``oid`` and ``signature``).

    Raises:
        ReleaseError: If GitHub's list may be cut short or does not add up.
    """
    owner, name = repo.split("/", 1)
    nodes: list[Mapping[str, Any]] = []
    after: str | None = None
    total = 0
    for _ in range(_COMMIT_LIST_LIMIT // 100 + 2):
        reply = gh.graphql(
            _COMMITS_QUERY, {"owner": owner, "name": name, "number": pr, "after": after}
        )
        if reply.get("errors"):
            raise ReleaseError(f"GitHub could not list the commits: {reply['errors']}")
        commits = reply["data"]["repository"]["pullRequest"]["commits"]
        total = int(commits["totalCount"])
        nodes.extend(node["commit"] for node in commits["nodes"])
        if not commits["pageInfo"]["hasNextPage"]:
            break
        after = commits["pageInfo"]["endCursor"]
    if total >= _COMMIT_LIST_LIMIT or len(nodes) != total:
        raise ReleaseError(
            f"GitHub's list of the commits on #{pr} is cut short or does not add up "
            f"({len(nodes)} listed, {total} counted), so they cannot be checked"
        )
    return nodes


def _touched_names(files: Iterable[Mapping[str, Any]]) -> set[str]:
    """List the paths a commit's files touch, counting where a rename came from.

    Args:
        files: The ``files`` of a commit, as GitHub's API shows them.

    Returns:
        The file names, and the previous names of renamed files.
    """
    names = {item["filename"] for item in files}
    names.update(item["previous_filename"] for item in files if item.get("previous_filename"))
    return names


def _range_oids(pr_dir: Path, main_sha: str, head_sha: str) -> set[str]:
    """List the commits a pull request holds that ``main`` lacks, from the checkout's history.

    Args:
        pr_dir: A checkout of the pull request's head, with ``main``'s history.
        main_sha: The commit ``main`` was at when the plan was made.
        head_sha: The pull request's head.

    Returns:
        The commits.

    Raises:
        ReleaseError: If git cannot list them.
    """
    proc = _git(pr_dir, "rev-list", f"{main_sha}..{head_sha}", check=False)
    if proc.returncode != 0:
        raise ReleaseError(f"git could not list {main_sha}..{head_sha}: {proc.stderr.strip()}")
    return set(proc.stdout.split())


def _require_checkout(pr_dir: Path, head_sha: str) -> None:
    """Check that a checkout is at the commit the plan was made for.

    Args:
        pr_dir: The checkout.
        head_sha: The commit it must be at.

    Raises:
        ReleaseError: If it is somewhere else.
    """
    proc = _git(pr_dir, "rev-parse", "HEAD", check=False)
    if proc.returncode != 0 or proc.stdout.strip() != head_sha:
        raise ReleaseError(f"The checkout of the pull request is not at {head_sha}")


def verify_commits(
    gh: Gh, repo: str, pr: int, app_slug: str, pr_dir: Path, main_sha: str, head_sha: str
) -> None:
    """Check that only Dependabot and this App wrote the pull request's commits.

    Every commit must be by ``dependabot[bot]`` or ``{app_slug}[bot]`` and be signed
    by GitHub with a valid signature. Dependabot's commits may change only
    ``ALLOWED_DEPENDABOT_FILES``, and may not rename a file from elsewhere. The
    App's commits, which include merges of ``main``, are not checked for files.
    The commits GitHub lists twice (REST and GraphQL) must be the ones the
    checkout holds between ``main_sha`` and ``head_sha``, so a change of the pull
    request's base cannot hide a commit.

    Args:
        gh: GitHub.
        repo: ``owner/name``.
        pr: The pull request.
        app_slug: The GitHub App's slug.
        pr_dir: A checkout of the pull request's head, with ``main``'s history.
        main_sha: The commit ``main`` was at when the plan was made.
        head_sha: The pull request's head.

    Raises:
        ReleaseError: Naming the first commit that fails.
    """
    allowed = {DEPENDABOT, f"{app_slug}[bot]"}
    signatures = {commit["oid"]: commit for commit in _pull_request_commits(gh, repo, pr)}
    # GraphQL shows no user for a bot account, so the author comes from the REST list.
    listed_commits = gh.api_list(f"/repos/{repo}/pulls/{pr}/commits")
    authors = {item["sha"]: (item.get("author") or {}).get("login") for item in listed_commits}
    expected = _range_oids(pr_dir, main_sha, head_sha)
    if (
        len(listed_commits) != len(signatures)
        or authors.keys() != signatures.keys()
        or signatures.keys() != expected
    ):
        raise ReleaseError(
            f"The lists of commits on #{pr} differ from the commits between main and the head, "
            "so they cannot be checked"
        )
    dependabot: list[str] = []
    for oid, commit in signatures.items():
        login = authors[oid]
        signature = commit.get("signature") or {}
        if login not in allowed:
            raise ReleaseError(f"Commit {oid} on #{pr} is by {login!r}, not Dependabot or the App")
        if not (signature.get("isValid") and signature.get("wasSignedByGitHub")):
            raise ReleaseError(f"Commit {oid} on #{pr} is not signed by GitHub")
        if login == DEPENDABOT:
            dependabot.append(oid)
    for oid in dependabot:
        listed = gh.api("GET", f"/repos/{repo}/commits/{oid}").get("files", [])
        if len(listed) >= _COMMIT_FILE_LIMIT:
            raise ReleaseError(f"GitHub's list of files in commit {oid} is cut short")
        outside = sorted(_touched_names(listed) - ALLOWED_DEPENDABOT_FILES)
        if outside:
            raise ReleaseError(f"Dependabot's commit {oid} changes files it may not: {outside}")


def run_release_script(repo_dir: Path, name: str, version: str) -> None:
    """Run ``scripts/release/<name>.py --version X.Y.Z``, when the project has it.

    The script runs with this Python, from ``repo_dir``, without the GitHub tokens.

    Args:
        repo_dir: A checkout.
        name: ``build``, ``pre_tag`` or ``post_tag``.
        version: The version, ``X.Y.Z``.

    Raises:
        ReleaseError: If the script exits with an error.
        ValueError: If the name or the version is not one this step may run.
    """
    if name not in _RELEASE_SCRIPTS:
        raise ValueError(f"Unknown release script {name!r}")
    if _PLAN_VERSION.fullmatch(version) is None:
        raise ValueError(f"Bad version: {version!r}")
    script = repo_dir / "scripts" / "release" / f"{name}.py"
    if not script.is_file():
        return
    env = {k: v for k, v in os.environ.items() if k not in {"GH_TOKEN", "GITHUB_TOKEN"}}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(  # noqa: S603  (fixed argv list, no shell)
        [sys.executable, str(script), "--version", version],
        cwd=repo_dir,
        env=env,
        check=False,
    )
    if proc.returncode != 0:
        raise ReleaseError(f"scripts/release/{name}.py failed with exit code {proc.returncode}")


def comment_once(gh: Gh, repo: str, pr: int, key: str, text: str, *, author: str) -> bool:
    """Comment on a pull request, unless the same kind of comment is already there.

    Only comments written by ``author`` count, since anyone can post a marker.

    Args:
        gh: GitHub.
        repo: ``owner/name``.
        pr: The pull request.
        key: Names the kind of comment; it goes into a hidden marker.
        text: The comment.
        author: The login that writes these comments, such as ``my-app[bot]``.

    Returns:
        True if a comment was added.
    """
    marker = _COMMENT_MARKER.format(key=key)
    path = f"/repos/{repo}/issues/{pr}/comments"
    for comment in gh.api_list(path):
        if (comment.get("user") or {}).get("login") == author and marker in (
            comment.get("body") or ""
        ):
            return False
    gh.api("POST", path, {"body": f"{text}\n\n{marker}"})
    return True


def _merge_main(gh: Gh, repo: str, head_ref: str) -> bool:
    """Merge ``main`` into a branch, through the API.

    Args:
        gh: GitHub.
        repo: ``owner/name``.
        head_ref: The branch.

    Returns:
        True when the branch has ``main`` now, False when the merge conflicts.

    Raises:
        GhError: For any other failure.
    """
    body = {"base": head_ref, "head": _MAIN, "commit_message": f"Merge {_MAIN} into {head_ref}"}
    try:
        gh.api("POST", f"/repos/{repo}/merges", body)
    except GhError as error:
        if error.status == 409:
            return False
        raise
    return True


def _conflict_comment(gh: Gh, repo: str, pr: int, author: str) -> None:
    """Tell a pull request that ``main`` cannot be merged into it.

    Args:
        gh: GitHub.
        repo: ``owner/name``.
        pr: The pull request.
        author: The login that writes the comment.
    """
    comment_once(
        gh,
        repo,
        pr,
        "conflict",
        f"Merging {_MAIN} into this branch conflicts, so it needs you. "
        f"Bring {_MAIN} in by hand, or close this pull request.",
        author=author,
    )


def _require_main_unmoved(gh: Gh, repo: str, main_sha: str) -> None:
    """Check that ``main`` is still where the plan was made.

    Args:
        gh: GitHub.
        repo: ``owner/name``.
        main_sha: The commit ``main`` was at.

    Raises:
        MainMoved: If ``main`` has moved.
    """
    current = gh.api("GET", f"/repos/{repo}/git/ref/heads/{_MAIN}")["object"]["sha"]
    if current != main_sha:
        raise MainMoved(
            f"{_MAIN} moved to {current} since the plan was made at {main_sha}; "
            "the run that the push to main starts will redo the release"
        )


def _copy_plan_files(plan_dir: Path, pr_dir: Path) -> None:
    """Copy the release files of a plan into the pull request checkout.

    Args:
        plan_dir: Where ``prepare`` wrote its results.
        pr_dir: A checkout of the pull request's head.

    Raises:
        ReleaseError: If a file is missing or is not a regular file, or the
            checkout holds a link where a release file goes.
    """
    for name in RELEASE_FILES:
        source = plan_dir / name
        if source.is_symlink() or not source.is_file():
            raise ReleaseError(f"{name} in the plan is missing or is not a regular file")
        if (pr_dir / name).is_symlink():
            raise ReleaseError(f"{name} in the pull request checkout is a link")
    for name in RELEASE_FILES:
        shutil.copyfile(plan_dir / name, pr_dir / name)


def _changed_paths(pr_dir: Path) -> tuple[list[str], list[str]]:
    """List the tracked files a build changed in a checkout.

    Untracked files are left out, as new_release.py does: a file a build leaves
    behind is not part of the release.

    Args:
        pr_dir: A checkout.

    Returns:
        The files to change, and the files to delete.

    Raises:
        ReleaseError: If a change is under ``.github/``, is not a regular file, or
            is outside the checkout.
    """
    out = _git(pr_dir, "status", "--porcelain", "-z", "--untracked-files=no").stdout
    entries = [entry for entry in out.split("\0") if entry]
    added: list[str] = []
    deleted: list[str] = []
    index = 0
    while index < len(entries):
        status, path = entries[index][:2], entries[index][3:]
        index += 1
        if status[0] in "RC":
            if status[0] == "R":
                deleted.append(entries[index])
            index += 1
        (deleted if "D" in status else added).append(path)
    for path in [*added, *deleted]:
        parts = Path(path).parts
        if not parts or parts[0].lower() == ".github" or ".." in parts or Path(path).is_absolute():
            raise ReleaseError(f"The release commit would change {path}, which is not allowed")
    for path in added:
        if (pr_dir / path).is_symlink() or not (pr_dir / path).is_file():
            raise ReleaseError(f"The release commit would change {path}, which is not a file")
    return added, deleted


def _require_pull_request(gh: Gh, repo: str, plan: Plan) -> None:
    """Check that the pull request is still the one the plan was made for.

    It must be open, by Dependabot, into ``main``, from a branch in this repo, and
    at the plan's head.

    Args:
        gh: GitHub.
        repo: ``owner/name``.
        plan: The plan.

    Raises:
        PullRequestClosed: If the pull request is merged or closed.
        ReleaseError: If anything else differs.
    """
    pr = gh.api("GET", f"/repos/{repo}/pulls/{plan.pr}")
    head = pr.get("head") or {}
    if pr.get("state") != "open":
        verb = "merged" if pr.get("merged_at") else "closed"
        raise PullRequestClosed(f"#{plan.pr} was {verb} since the plan was made; nothing to do")
    if not (
        (pr.get("user") or {}).get("login") == DEPENDABOT
        and (pr.get("base") or {}).get("ref") == _MAIN
        and (head.get("repo") or {}).get("full_name") == repo
        and head.get("sha") == plan.head_sha
        and head.get("ref") == plan.head_ref
    ):
        raise ReleaseError(
            f"#{plan.pr} is not the open Dependabot pull request into {_MAIN} at the "
            "head the plan was made for"
        )


def _commit_release(gh: Gh, repo: str, plan: Plan, plan_dir: Path, pr_dir: Path) -> None:
    """Build the release commit and send it to the pull request's branch.

    Args:
        gh: GitHub.
        repo: ``owner/name``.
        plan: The plan, whose action is ``commit_release``.
        plan_dir: Where ``prepare`` wrote its results.
        pr_dir: A checkout of the pull request's head.

    Raises:
        ReleaseError: If a step refuses.
    """
    if plan.version is None:
        raise ReleaseError("A release commit needs a version")
    _require_checkout(pr_dir, plan.head_sha)
    _copy_plan_files(plan_dir, pr_dir)
    run_release_script(pr_dir, "build", plan.version)
    added, deleted = _changed_paths(pr_dir)
    if not added and not deleted:
        raise ReleaseError("The release commit would change nothing")
    changes = _file_changes(pr_dir, added, deleted)
    _require_pull_request(gh, repo, plan)
    reply = gh.graphql(
        _CREATE_COMMIT,
        {
            "input": {
                "branch": {"repositoryNameWithOwner": repo, "branchName": plan.head_ref},
                "message": {"headline": f"{_RELEASE_SUBJECT}{plan.version} (#{plan.pr})"},
                "fileChanges": changes,
                "expectedHeadOid": plan.head_sha,
            }
        },
    )
    if reply.get("errors"):
        raise ReleaseError(f"GitHub refused the release commit: {reply['errors']}")


def _file_changes(checkout: Path, added: Sequence[str], deleted: Sequence[str]) -> dict[str, Any]:
    """Write a checkout's changed files as ``fileChanges`` for ``createCommitOnBranch``.

    Args:
        checkout: The checkout.
        added: Files to add or change, as ``_changed_paths`` lists them.
        deleted: Files to delete.

    Returns:
        The ``additions`` (with base64 contents) and, when there are any, ``deletions``.
    """
    changes: dict[str, Any] = {
        "additions": [
            {
                "path": path,
                "contents": base64.b64encode((checkout / path).read_bytes()).decode("ascii"),
            }
            for path in added
        ]
    }
    if deleted:
        changes["deletions"] = [{"path": path} for path in deleted]
    return changes


def _release_to_undo(gh: Gh, repo: str, number: int, app_slug: str) -> tuple[str, str] | None:
    """Find the App's release commit on a pull request that no revert has undone yet.

    Only commits GitHub shows as the App's count. A release commit's subject
    starts with ``Release v``; the App's revert commit names the commit it undoes.

    Args:
        gh: GitHub.
        repo: ``owner/name``.
        number: The pull request.
        app_slug: The GitHub App's slug.

    Returns:
        The release commit and its subject, or None when there is none left to undo.

    Raises:
        ReleaseError: If more than one is left, which the workflow never makes.
    """
    author = f"{app_slug}[bot]"
    released: dict[str, str] = {}
    undone: set[str] = set()
    for item in gh.api_list(f"/repos/{repo}/pulls/{number}/commits"):
        if (item.get("author") or {}).get("login") != author:
            continue
        message = (item.get("commit") or {}).get("message") or ""
        subject = message.partition("\n")[0].strip()
        if subject.startswith(_RELEASE_SUBJECT):
            released[str(item["sha"])] = subject
        undone.update(_REVERTS.findall(message))
    left = [sha for sha in released if sha not in undone]
    if len(left) > 1:
        raise ReleaseError(
            f"#{number} holds {len(left)} release commits that are not undone, so it needs you"
        )
    return (left[0], released[left[0]]) if left else None


def _revert_changes(checkout: Path, head_sha: str, release_sha: str) -> dict[str, Any] | None:
    """Work out the file changes that undo a commit, with ``git revert --no-commit``.

    The checkout is put at ``head_sha`` for this, and left there, clean.

    Args:
        checkout: A checkout that holds both commits.
        head_sha: The pull request's head.
        release_sha: The commit to undo.

    Returns:
        ``fileChanges`` for ``createCommitOnBranch``, or None when undoing conflicts.

    Raises:
        ReleaseError: If a commit is badly formed or missing from the checkout, or
            undoing would change nothing or a file it may not change.
    """
    for sha in (head_sha, release_sha):
        if _SHA.fullmatch(sha) is None:
            raise ReleaseError(f"Bad commit: {sha!r}")
    if _git(checkout, "checkout", "-q", "--detach", head_sha, check=False).returncode != 0:
        raise ReleaseError(f"The checkout lacks {head_sha}, so its release commit stays")
    try:
        if _git(checkout, "revert", "--no-commit", release_sha, check=False).returncode != 0:
            return None
        added, deleted = _changed_paths(checkout)
        if not added and not deleted:
            raise ReleaseError(f"Undoing {release_sha} would change nothing")
        return _file_changes(checkout, added, deleted)
    finally:
        _git(checkout, "reset", "-q", "--hard", head_sha, check=False)


def _bring_main_in(
    gh: Gh, repo: str, number: int, head_sha: str, head_ref: str, checkout: Path, app_slug: str
) -> bool:
    """Merge ``main`` into a pull request's branch, undoing the App's release commit first.

    A release commit puts a changelog section and a version where ``main`` has put
    its own, so a merge over it always conflicts. It is undone by a revert commit,
    sent as the App through the API at ``head_sha``, so GitHub signs it and refuses
    it if the branch moved. ``prepare`` then makes a new release commit with the
    next version.

    Args:
        gh: GitHub, with the App's token.
        repo: ``owner/name``.
        number: The pull request.
        head_sha: Its head, as just read from GitHub.
        head_ref: Its branch.
        checkout: A checkout that holds the head and its history.
        app_slug: The GitHub App's slug.

    Returns:
        True when the branch has ``main`` now, False when undoing or merging conflicts.

    Raises:
        ReleaseError: If undoing the release commit is refused.
        GhError: For a failed call other than a conflicting merge.
    """
    found = _release_to_undo(gh, repo, number, app_slug)
    if found is not None:
        release_sha, subject = found
        changes = _revert_changes(checkout, head_sha, release_sha)
        if changes is None:
            return False
        reply = gh.graphql(
            _CREATE_COMMIT,
            {
                "input": {
                    "branch": {"repositoryNameWithOwner": repo, "branchName": head_ref},
                    "message": {
                        "headline": f'Revert "{subject}"',
                        "body": f"This reverts commit {release_sha}.",
                    },
                    "fileChanges": changes,
                    "expectedHeadOid": head_sha,
                }
            },
        )
        if reply.get("errors"):
            raise ReleaseError(
                f"GitHub refused the commit that undoes {release_sha}: {reply['errors']}"
            )
    return _merge_main(gh, repo, head_ref)


def publish(gh: Gh, repo: str, plan: Plan, plan_dir: Path, pr_dir: Path, app_slug: str) -> None:
    """Carry out a plan on its pull request.

    Merging ``main`` in, or sending the release commit, ends the run: the push
    starts a new one. A merge to ``main`` ends it too, and the push it causes
    starts the run that tags.

    Args:
        gh: GitHub, with the App's token.
        repo: ``owner/name``.
        plan: The plan from ``prepare``.
        plan_dir: Where ``prepare`` wrote its results.
        pr_dir: A checkout of the pull request's head.
        app_slug: The GitHub App's slug.

    Raises:
        MainMoved: If ``main`` moved since the plan was made.
        HeadMoved: If a step failed and the pull request's head is no longer the
            plan's; the push that moved it starts a new run.
        ReleaseError: If the pull request is not the one the plan was made for, a
            commit fails the check, a merge conflicts, or a release script fails.
    """
    try:
        _publish(gh, repo, plan, plan_dir, pr_dir, app_slug)
    except Superseded:
        raise
    except ReleaseError as error:
        try:
            head = (gh.api("GET", f"/repos/{repo}/pulls/{plan.pr}").get("head") or {}).get("sha")
        except GhError:
            raise error from None
        if head != plan.head_sha:
            raise HeadMoved(
                f"The head of #{plan.pr} moved to {head} since the plan was made at "
                f"{plan.head_sha}; the run that the push starts will redo the release"
            ) from error
        raise


def _publish(gh: Gh, repo: str, plan: Plan, plan_dir: Path, pr_dir: Path, app_slug: str) -> None:
    """Carry out a plan on its pull request, without telling a moved head from a failure.

    Args:
        gh: GitHub, with the App's token.
        repo: ``owner/name``.
        plan: The plan from ``prepare``.
        plan_dir: Where ``prepare`` wrote its results.
        pr_dir: A checkout of the pull request's head.
        app_slug: The GitHub App's slug.

    Raises:
        MainMoved: If ``main`` moved since the plan was made.
        ReleaseError: If a step refuses.
    """
    _require_pull_request(gh, repo, plan)
    author = f"{app_slug}[bot]"
    if plan.action == "wait":
        reason = f"This pull request waits for you: {plan.reason}"
        comment_once(gh, repo, plan.pr, "wait", reason, author=author)
        return
    if plan.action == "merge_main":
        if not _bring_main_in(gh, repo, plan.pr, plan.head_sha, plan.head_ref, pr_dir, app_slug):
            _conflict_comment(gh, repo, plan.pr, author)
            raise ReleaseError(f"Bringing {_MAIN} into #{plan.pr} conflicts")
        return
    if plan.release:
        _require_main_unmoved(gh, repo, plan.main_sha)
    if plan.action == "commit_release":
        verify_commits(gh, repo, plan.pr, app_slug, pr_dir, plan.main_sha, plan.head_sha)
        _commit_release(gh, repo, plan, plan_dir, pr_dir)
        return
    wait_for_check(gh, repo, plan.head_sha)
    verify_commits(gh, repo, plan.pr, app_slug, pr_dir, plan.main_sha, plan.head_sha)
    body: dict[str, Any] = {"merge_method": "squash", "sha": plan.head_sha}
    if plan.release:
        if plan.version is None:
            raise ReleaseError("A release needs a version")
        _require_checkout(pr_dir, plan.head_sha)
        run_release_script(pr_dir, "pre_tag", plan.version)
        body["commit_title"] = f"{_RELEASE_SUBJECT}{plan.version} (#{plan.pr})"
    _require_main_unmoved(gh, repo, plan.main_sha)
    _require_pull_request(gh, repo, plan)
    gh.api("PUT", f"/repos/{repo}/pulls/{plan.pr}/merge", body)


def refresh(gh: Gh, repo: str, prs: Sequence[int], app_slug: str, work_dir: Path) -> None:
    """Merge ``main`` into Dependabot pull requests that lack its latest commit.

    A pull request that is not an open Dependabot pull request into ``main``
    from this repo is skipped. The App's release commit on a branch is undone
    first (see ``_bring_main_in``). A conflict gets a comment. Every pull
    request is tried, and the failures are reported together.

    Args:
        gh: GitHub.
        repo: ``owner/name``.
        prs: The pull requests' numbers.
        app_slug: The GitHub App's slug, whose comments count as its own.
        work_dir: A clone with every branch, where a release commit is undone.

    Raises:
        ReleaseError: Naming every pull request that failed, with the reason.
    """
    author = f"{app_slug}[bot]"
    failures: list[str] = []
    for number in prs:
        try:
            pr = gh.api("GET", f"/repos/{repo}/pulls/{number}")
            head = pr.get("head") or {}
            if (
                pr.get("state") != "open"
                or (pr.get("user") or {}).get("login") != DEPENDABOT
                or (pr.get("base") or {}).get("ref") != _MAIN
                or (head.get("repo") or {}).get("full_name") != repo
            ):
                sys.stdout.write(f"#{number} skipped: not an open Dependabot pull request\n")
                continue
            if not _bring_main_in(
                gh, repo, number, str(head.get("sha")), head["ref"], work_dir, app_slug
            ):
                _conflict_comment(gh, repo, number, author)
                failures.append(f"#{number} (bringing {_MAIN} in conflicts)")
        except (GhError, ReleaseError) as error:
            failures.append(f"#{number} ({error})")
    if failures:
        raise ReleaseError(f"Could not bring {_MAIN} into: {'; '.join(failures)}")


def tag_release(gh: Gh, repo: str, main_dir: Path, version: str, sha: str) -> None:
    """Tag a release commit on ``main``, then run the project's ``post_tag`` step.

    When the tag already names this commit, another run made it, and nothing is
    done: that run also ran ``post_tag``.

    Args:
        gh: GitHub, with the App's token.
        repo: ``owner/name``.
        main_dir: A checkout of ``main`` at ``sha``.
        version: The version, ``X.Y.Z``.
        sha: The release commit.

    Raises:
        ReleaseError: If the version or the commit is badly formed, the tag names
            another commit, or the step fails.
    """
    if _PLAN_VERSION.fullmatch(version) is None:
        raise ReleaseError(f"Bad version: {version!r}")
    if _SHA.fullmatch(sha) is None:
        raise ReleaseError(f"Bad commit: {sha!r}")
    tagged = _tagged_commit(gh, repo, f"v{version}")
    if tagged == sha:
        sys.stdout.write(f"v{version} already names {sha}: nothing to do\n")
        return
    if tagged is not None:
        raise ReleaseError(f"v{version} already names another commit, {tagged}")
    tag = gh.api(
        "POST",
        f"/repos/{repo}/git/tags",
        {"tag": f"v{version}", "message": f"Release {version}", "object": sha, "type": "commit"},
    )
    gh.api("POST", f"/repos/{repo}/git/refs", {"ref": f"refs/tags/v{version}", "sha": tag["sha"]})
    run_release_script(main_dir, "post_tag", version)


def _tagged_commit(gh: Gh, repo: str, tag: str) -> str | None:
    """Find the commit a tag names.

    Args:
        gh: GitHub.
        repo: ``owner/name``.
        tag: The tag's name, such as ``v1.2.4``.

    Returns:
        The commit, or None when there is no such tag.

    Raises:
        GhError: If a call fails for another reason than a missing tag.
    """
    try:
        target = gh.api("GET", f"/repos/{repo}/git/ref/tags/{tag}")["object"]
    except GhError as error:
        if error.status == 404:
            return None
        raise
    if target.get("type") == "tag":
        target = gh.api("GET", f"/repos/{repo}/git/tags/{target['sha']}")["object"]
    return str(target.get("sha"))


def _bot_identity(gh: Gh, app_slug: str) -> list[str]:
    """Write the git options that make the App's bot user the author.

    Args:
        gh: GitHub.
        app_slug: The GitHub App's slug.

    Returns:
        ``-c`` options for one git command. Nothing is written to git's config.
    """
    login = f"{app_slug}[bot]"
    found = gh.api("GET", f"/users/{quote(login)}")
    return [
        "-c",
        f"user.name={login}",
        "-c",
        f"user.email={found['id']}+{login}@users.noreply.{gh.host}",
    ]


def _merge_main_locally(work_dir: Path, branch: str, main_sha: str, identity: list[str]) -> None:
    """Merge ``main`` into a new branch from ``develop``, resolving a changelog conflict.

    Args:
        work_dir: A clone with the remote branches.
        branch: The new branch.
        main_sha: The commit of ``main`` to merge.
        identity: The ``-c`` options naming the author.

    Raises:
        ReleaseError: If anything other than ``CHANGELOG.md`` conflicts.
    """
    develop = f"origin/{_DEVELOP}"
    _git(work_dir, "checkout", "-q", "-B", branch, develop)
    message = f"Merge {_MAIN} into {_DEVELOP}"
    merged = _git(
        work_dir, *identity, "merge", "--no-ff", "--no-edit", "-m", message, main_sha, check=False
    )
    if merged.returncode == 0:
        return
    unmerged = _git(work_dir, "diff", "--name-only", "--diff-filter=U").stdout.split()
    if unmerged != ["CHANGELOG.md"]:
        _git(work_dir, "merge", "--abort", check=False)
        raise ReleaseError(
            f"Merging {_MAIN} into {_DEVELOP} conflicts in {unmerged or 'unknown files'}: "
            f"{(merged.stderr or merged.stdout).strip()}"
        )
    base = _git(work_dir, "merge-base", develop, main_sha).stdout.strip()
    texts = [_git_show(work_dir, rev, "CHANGELOG.md") for rev in (develop, main_sha, base)]
    if any(text is None for text in texts):
        _git(work_dir, "merge", "--abort", check=False)
        raise ReleaseError("CHANGELOG.md is missing on develop, main or their merge base")
    develop_text, main_text, base_text = (text or "" for text in texts)
    resolved = merge_changelogs(develop_text, main_text, base_text)
    (work_dir / "CHANGELOG.md").write_text(resolved, encoding="utf-8", newline="\n")
    _git(work_dir, "add", "CHANGELOG.md")
    _git(work_dir, *identity, "commit", "--no-edit")


def _finish_merge_back(gh: Gh, repo: str, number: int, sha: str, branch: str) -> None:
    """Wait for a merge-back pull request, merge it with a merge commit, and delete its branch.

    The pull request is looked at again just before the merge: it must still be open,
    into ``develop``, from ``branch`` in this repo, at ``sha``. GitHub also refuses the
    merge unless the branch is still at ``sha``. A branch that is
    already gone (repos can delete head branches on merge) counts as deleted.

    Args:
        gh: GitHub.
        repo: ``owner/name``.
        number: The pull request.
        sha: The branch's last commit, which this script built.
        branch: The branch.

    Raises:
        ReleaseError: If the pull request is no longer what was built.
        GhError: If the merge fails, or the branch cannot be deleted for another reason.
    """
    wait_for_check(gh, repo, sha)
    pr = gh.api("GET", f"/repos/{repo}/pulls/{number}")
    head = pr.get("head") or {}
    if not (
        pr.get("state") == "open"
        and (pr.get("base") or {}).get("ref") == _DEVELOP
        and head.get("ref") == branch
        and (head.get("repo") or {}).get("full_name") == repo
        and head.get("sha") == sha
    ):
        raise ReleaseError(
            f"#{number} is no longer the open pull request from {branch} into {_DEVELOP} "
            f"at {sha}, so it is not merged"
        )
    gh.api("PUT", f"/repos/{repo}/pulls/{number}/merge", {"merge_method": "merge", "sha": sha})
    try:
        gh.api("DELETE", f"/repos/{repo}/git/refs/heads/{branch}")
    except GhError as error:
        if error.status not in {404, 422}:
            raise


def merge_back(gh: Gh, repo: str, work_dir: Path, main_sha: str, app_slug: str) -> None:
    """Bring ``main`` into ``develop`` through a pull request.

    The merge is always built here, never taken from a branch or pull request that
    already exists: anyone with push access can write to that branch. It is pushed
    to ``security-merge-back/<sha12>`` (replacing what was there, only if the branch
    still is what the clone saw), and the pull request is merged at that exact commit.

    The only ``git push`` this script makes is here. It reads the token from
    ``GH_TOKEN`` through a one-command credential helper.

    Args:
        gh: GitHub, with the App's token.
        repo: ``owner/name``.
        work_dir: A clone with all remote branches, and no stored credentials.
        main_sha: The commit of ``main`` to bring in.
        app_slug: The GitHub App's slug.

    Raises:
        ReleaseError: On a conflict other than the changelog, or a failed check.
    """
    if _SHA.fullmatch(main_sha) is None:
        raise ReleaseError(f"Bad commit: {main_sha!r}")
    if _APP_SLUG.fullmatch(app_slug) is None:
        raise ReleaseError(f"Bad app slug: {app_slug!r}")
    develop = f"refs/remotes/origin/{_DEVELOP}"
    if _git(work_dir, "rev-parse", "--verify", "--quiet", develop, check=False).returncode != 0:
        sys.stdout.write("no develop branch: nothing to merge back\n")
        return
    ancestor = _git(work_dir, "merge-base", "--is-ancestor", main_sha, develop, check=False)
    if ancestor.returncode == 0:
        sys.stdout.write("develop already has main: nothing to merge back\n")
        return
    if ancestor.returncode != 1:
        raise subprocess.CalledProcessError(
            ancestor.returncode, ancestor.args, ancestor.stdout, ancestor.stderr
        )
    branch = f"{_MERGE_BACK_PREFIX}{main_sha[:12]}"
    _merge_main_locally(work_dir, branch, main_sha, _bot_identity(gh, app_slug))
    sha = _git(work_dir, "rev-parse", "HEAD").stdout.strip()
    seen = _git(
        work_dir, "rev-parse", "--verify", "--quiet", f"refs/remotes/origin/{branch}", check=False
    )
    push = ["push"]
    if seen.returncode == 0:
        push.append(f"--force-with-lease=refs/heads/{branch}:{seen.stdout.strip()}")
    pushed = _git(
        work_dir,
        "-c",
        "credential.helper=",
        "-c",
        f"credential.helper={_CREDENTIAL_HELPER}",
        *push,
        "origin",
        f"HEAD:refs/heads/{branch}",
        check=False,
    )
    if pushed.returncode != 0:
        raise ReleaseError(
            f"The push to {branch} was refused (it may have moved since the fetch): "
            f"{pushed.stderr.strip()}"
        )
    owner = repo.split("/", 1)[0]
    number: int | None = None
    for pr in gh.api_list(f"/repos/{repo}/pulls?base={_DEVELOP}&state=open&head={owner}:{branch}"):
        if (
            pr["head"]["ref"] == branch
            and (pr["head"].get("repo") or {}).get("full_name") == repo
            and (pr.get("base") or {}).get("ref") == _DEVELOP
        ):
            number = int(pr["number"])
            break
    if number is None:
        opened = gh.api(
            "POST",
            f"/repos/{repo}/pulls",
            {
                "title": f"Merge {_MAIN} into {_DEVELOP} ({main_sha[:12]})",
                "head": branch,
                "base": _DEVELOP,
                "body": f"Brings {_MAIN} at {main_sha} into {_DEVELOP}, after a security release.",
            },
        )
        number = int(opened["number"])
    _finish_merge_back(gh, repo, number, sha, branch)


def notify_failure(gh: Gh, repo: str, run_url: str) -> None:
    """Open an issue about a failed run, or add to the open one.

    Runs with ``GITHUB_TOKEN`` rather than the App's token, so it works when the
    App's token is what failed. Only an issue that ``github-actions[bot]`` opened
    is reused, since anyone can open one with the same title. The issue goes to the
    repo owner when that is a user.

    Args:
        gh: GitHub.
        repo: ``owner/name``.
        run_url: The failed run's web address.

    Raises:
        ReleaseError: If the address is not a web address.
    """
    if not run_url.startswith("https://") or any(char.isspace() for char in run_url):
        raise ReleaseError(f"Bad run address: {run_url!r}")
    text = f"The security auto-merge run failed: {run_url}"
    for issue in gh.api_list(f"/repos/{repo}/issues?state=open"):
        if (
            issue.get("title") == _FAILURE_TITLE
            and "pull_request" not in issue
            and (issue.get("user") or {}).get("login") == _FAILURE_AUTHOR
        ):
            gh.api("POST", f"/repos/{repo}/issues/{issue['number']}/comments", {"body": text})
            return
    owner = gh.api("GET", f"/repos/{repo}")["owner"]
    body: dict[str, Any] = {"title": _FAILURE_TITLE, "body": text}
    body["assignees"] = [owner["login"]] if owner.get("type") == "User" else []
    try:
        gh.api("POST", f"/repos/{repo}/issues", body)
    except GhError as error:
        if error.status != 422 or not body["assignees"]:
            raise
        body["assignees"] = []
        gh.api("POST", f"/repos/{repo}/issues", body)


def write_outputs(values: Mapping[str, str], path: str | None) -> None:
    """Write ``key=value`` lines for a workflow's ``$GITHUB_OUTPUT``.

    Args:
        values: Output name -> one-line text.
        path: The ``GITHUB_OUTPUT`` file to append to, or None to print instead.

    Raises:
        ValueError: If a value holds a newline, which could inject another output.
    """
    lines = []
    for key, value in values.items():
        if "\n" in value or "\r" in value:
            raise ValueError(f"Output {key!r} holds a newline")
        lines.append(f"{key}={value}\n")
    if path is None:
        sys.stdout.write("".join(lines))
        return
    with open(path, "a", encoding="utf-8", newline="\n") as handle:
        handle.write("".join(lines))


def server_host(environ: Mapping[str, str]) -> str:
    """Read the repo's host from the runner's ``GITHUB_SERVER_URL``.

    Args:
        environ: The environment.

    Returns:
        ``github.com`` or ``<org>.ghe.com``; ``github.com`` when the variable is not set.

    Raises:
        ReleaseError: If the variable names any other server.
    """
    found = _SERVER_URL.fullmatch(environ.get("GITHUB_SERVER_URL", f"https://{_GITHUB_COM}"))
    if found is None:
        raise ReleaseError("GITHUB_SERVER_URL is not https://github.com or https://<org>.ghe.com")
    return found.group(1).lower()


def find_gh() -> Gh:
    """Find the ``gh`` program, to ask the host the runner works for.

    Returns:
        A ready ``Gh``.

    Raises:
        GhError: When ``gh`` is not installed.
        ReleaseError: When the runner works for a server this script does not support.
    """
    exe = shutil.which("gh")
    if exe is None:
        raise GhError("gh is not installed")
    return Gh(exe, server_host(os.environ))


def _run_select(args: argparse.Namespace) -> int:
    """Run the ``select`` command.

    Args:
        args: The parsed command line.

    Returns:
        The exit code.
    """
    event = json.loads(Path(args.event_path).read_text(encoding="utf-8"))
    chosen = select(find_gh(), args.repo, args.event_name, event, args.git_dir)
    write_outputs(chosen.outputs(), os.environ.get("GITHUB_OUTPUT"))
    sys.stdout.write(f"{' '.join(chosen.reason.splitlines())}\n")
    return 0


def _run_prepare(args: argparse.Namespace) -> int:
    """Run the ``prepare`` command.

    Args:
        args: The parsed command line.

    Returns:
        The exit code.
    """
    plan = prepare(
        args.main_dir,
        args.pr_dir,
        args.out_dir,
        pr=args.pr,
        head_sha=args.head_sha,
        main_sha=args.main_sha,
        head_ref=args.head_ref,
        main_clean=args.main_clean,
        autorelease=args.autorelease,
        container=args.container,
        repo=args.repo,
        host=server_host(os.environ),
        today=datetime.now(UTC).date(),
        run_audit=uv_audit,
        released=args.released or None,
    )
    outputs = {"action": plan.action, "release": "true" if plan.release else "false"}
    write_outputs(outputs, os.environ.get("GITHUB_OUTPUT"))
    sys.stdout.write(f"{plan.action}: {plan.reason}\n")
    return 0


def _run_publish(args: argparse.Namespace) -> int:
    """Run the ``publish`` command.

    Args:
        args: The parsed command line.

    Returns:
        The exit code.
    """
    plan_dir: Path = args.plan_dir
    plan = Plan.from_json((plan_dir / "plan.json").read_text(encoding="utf-8"))
    try:
        publish(find_gh(), args.repo, plan, plan_dir, args.pr_dir, args.app_slug)
    except Superseded as superseded:
        sys.stdout.write(f"{superseded}\n")
        return 0
    sys.stdout.write(f"{plan.action} done for #{plan.pr}\n")
    return 0


def _run_refresh(args: argparse.Namespace) -> int:
    """Run the ``refresh`` command.

    Args:
        args: The parsed command line.

    Returns:
        The exit code.

    Raises:
        ValueError: If ``--prs`` holds something other than numbers.
    """
    numbers = [int(word) for word in args.prs.split()]
    if numbers:
        refresh(find_gh(), args.repo, numbers, args.app_slug, args.work_dir)
    return 0


def _run_tag(args: argparse.Namespace) -> int:
    """Run the ``tag`` command.

    Args:
        args: The parsed command line.

    Returns:
        The exit code.
    """
    tag_release(find_gh(), args.repo, args.main_dir, args.version, args.sha)
    sys.stdout.write(f"tagged v{args.version}\n")
    return 0


def _run_merge_back(args: argparse.Namespace) -> int:
    """Run the ``merge-back`` command.

    Args:
        args: The parsed command line.

    Returns:
        The exit code.
    """
    merge_back(find_gh(), args.repo, args.work_dir, args.main_sha, args.app_slug)
    return 0


def _run_notify(args: argparse.Namespace) -> int:
    """Run the ``notify`` command.

    Args:
        args: The parsed command line.

    Returns:
        The exit code.
    """
    notify_failure(find_gh(), args.repo, args.run_url)
    return 0


def _truth(text: str) -> bool:
    """Read ``true`` or ``false`` from the command line.

    Args:
        text: The argument.

    Returns:
        The boolean.

    Raises:
        argparse.ArgumentTypeError: If the text is neither.
    """
    if text not in {"true", "false"}:
        raise argparse.ArgumentTypeError(f"expected true or false, got {text!r}")
    return text == "true"


def _directory(text: str) -> Path:
    """Read a directory from the command line as an absolute path.

    A release script runs with the checkout as its working directory, where a
    path relative to the workflow's working directory would point elsewhere.

    Args:
        text: The argument, such as ``pr``.

    Returns:
        The absolute path.
    """
    return Path(text).resolve()


def _parser() -> argparse.ArgumentParser:
    """Build the command line parser.

    Every directory option becomes an absolute ``Path``.

    Returns:
        The parser, with one subcommand per step.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    pick = commands.add_parser("select", help="pick the pull request to merge")
    pick.add_argument("--event-name", required=True)
    pick.add_argument("--event-path", required=True)
    pick.add_argument("--repo", required=True, help="OWNER/NAME")
    pick.add_argument("--git-dir", required=True, type=_directory)
    pick.set_defaults(run=_run_select)
    plan = commands.add_parser("prepare", help="decide the release and write the plan")
    for option in ("--main-dir", "--pr-dir", "--out-dir"):
        plan.add_argument(option, required=True, type=_directory)
    for option in ("--head-sha", "--main-sha", "--head-ref"):
        plan.add_argument(option, required=True)
    plan.add_argument("--pr", required=True, type=int)
    plan.add_argument("--repo", required=True, help="OWNER/NAME")
    for option in ("--main-clean", "--autorelease", "--container"):
        plan.add_argument(option, required=True, type=_truth, metavar="true|false")
    plan.add_argument("--released", default="", help="select's released version, or empty")
    plan.set_defaults(run=_run_prepare)
    pub = commands.add_parser("publish", help="carry out the plan on its pull request")
    for option in ("--repo", "--app-slug"):
        pub.add_argument(option, required=True)
    for option in ("--plan-dir", "--pr-dir"):
        pub.add_argument(option, required=True, type=_directory)
    pub.set_defaults(run=_run_publish)
    stale = commands.add_parser("refresh", help="merge main into stale Dependabot pull requests")
    stale.add_argument("--repo", required=True, help="OWNER/NAME")
    stale.add_argument("--app-slug", required=True)
    stale.add_argument("--prs", default="", help="space-separated pull request numbers")
    stale.add_argument("--work-dir", required=True, type=_directory)
    stale.set_defaults(run=_run_refresh)
    tagging = commands.add_parser("tag", help="tag a release commit on main")
    for option in ("--repo", "--version", "--sha"):
        tagging.add_argument(option, required=True)
    tagging.add_argument("--main-dir", required=True, type=_directory)
    tagging.set_defaults(run=_run_tag)
    back = commands.add_parser("merge-back", help="merge main into develop")
    for option in ("--repo", "--main-sha", "--app-slug"):
        back.add_argument(option, required=True)
    back.add_argument("--work-dir", required=True, type=_directory)
    back.set_defaults(run=_run_merge_back)
    notice = commands.add_parser("notify", help="report a failed run")
    for option in ("--repo", "--run-url"):
        notice.add_argument(option, required=True)
    notice.set_defaults(run=_run_notify)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command line.

    Args:
        argv: The arguments after the program name; the real ones when None.

    Returns:
        The exit code: 0 when done, also when nothing qualifies; 1 on an error.
    """
    args = _parser().parse_args(argv)
    try:
        return int(args.run(args))
    except GhError as error:
        sys.stderr.write(f"ERROR: {error}\n")
    except ReleaseError as error:
        sys.stderr.write(f"ERROR: {error}\n")
    except ValueError as error:
        sys.stderr.write(f"ERROR: {error}\n")
    except RuntimeError as error:
        sys.stderr.write(f"ERROR: {error}\n")
    except subprocess.CalledProcessError as error:
        sys.stderr.write(f"ERROR: git failed: {(error.stderr or '').strip()}\n")
    return 1


if __name__ == "__main__":
    sys.exit(main())

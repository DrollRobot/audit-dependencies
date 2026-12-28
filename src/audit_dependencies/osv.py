"""Ask OSV which advisories apply to each version of a package, and read the advisories.

Requests:

    POST https://api.osv.dev/v1/querybatch
        One query per (package, version). Returns only advisory IDs, in query order.
        At most 1000 queries per request: a live test on 2026-12-03 got HTTP 400
        "too many queries" at 1001. The OSV docs do not state the limit.
    GET https://api.osv.dev/v1/vulns/<id>
        One advisory's details: aliases, summary, withdrawn date, affected ranges.

A query result that holds ``next_page_token`` has more advisories. Only those queries are sent
again, each with its own token, until no token comes back.

Only versions that ``packaging`` can parse are sent. A live test got advisories back for the
version text ``not-a-version``.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from packaging.utils import NormalizedName, canonicalize_name

from audit_dependencies.errors import FetchError
from audit_dependencies.transport import OSV_HOST, Transport

ECOSYSTEM = "PyPI"
BATCH_LIMIT = 1000
MAX_ROUNDS = 50
ID_PATTERN = re.compile(r"[A-Za-z0-9._:-]+")


@dataclass(frozen=True, order=True)
class Query:
    """One question for OSV: which advisories apply to this version of this package?

    Attributes:
        name: The package name, normalized.
        version: The version text, as PyPI or uv.lock lists it.
    """

    name: NormalizedName
    version: str


@dataclass(frozen=True)
class Advisory:
    """The parts of one OSV advisory the report uses.

    Attributes:
        id: The advisory ID, such as ``GHSA-6w46-j5rx-g56g``.
        aliases: Other IDs for the same issue, such as CVE IDs.
        summary: One line describing the issue. Empty when the advisory has none.
        withdrawn: The advisory was withdrawn. Withdrawn advisories are ignored.
        fixed: ``(package, version)`` for each "fixed" event in a PyPI version range.
    """

    id: str
    aliases: tuple[str, ...]
    summary: str
    withdrawn: bool
    fixed: tuple[tuple[NormalizedName, str], ...]

    def fixed_versions(self, name: NormalizedName) -> tuple[str, ...]:
        """Return the versions this advisory says fix the issue in one package.

        Args:
            name: The package name, normalized.

        Returns:
            The versions, in the order the advisory lists them, without repeats.
        """
        return tuple(dict.fromkeys(version for package, version in self.fixed if package == name))


def query_batch(transport: Transport, queries: Iterable[Query]) -> dict[Query, frozenset[str]]:
    """Ask OSV which advisories apply to each query.

    Repeated queries are sent once. Queries are split into requests of at most
    :data:`BATCH_LIMIT`.

    Args:
        transport: The HTTP client.
        queries: The questions.

    Returns:
        The advisory IDs for each query, including withdrawn ones.

    Raises:
        FetchError: A request failed, a response is not in the expected form, or OSV returned
            more pages than :data:`MAX_ROUNDS`.
    """
    unique = list(dict.fromkeys(queries))
    found: dict[Query, set[str]] = {query: set() for query in unique}
    pending: list[tuple[Query, str | None]] = [(query, None) for query in unique]
    rounds = 0
    while pending:
        rounds += 1
        if rounds > MAX_ROUNDS:
            raise FetchError(f"OSV returned more than {MAX_ROUNDS} pages of results")
        next_pending: list[tuple[Query, str | None]] = []
        for start in range(0, len(pending), BATCH_LIMIT):
            chunk = pending[start : start + BATCH_LIMIT]
            body = {"queries": [_query_body(query, token) for query, token in chunk]}
            results = _batch_results(transport.post(OSV_HOST, "/v1/querybatch", body), len(chunk))
            for (query, _token), result in zip(chunk, results, strict=True):
                found[query].update(_result_ids(result))
                token = result.get("next_page_token")
                if token:
                    if not isinstance(token, str):
                        raise FetchError("OSV querybatch: next_page_token is not a string")
                    next_pending.append((query, token))
        pending = next_pending
    return {query: frozenset(ids) for query, ids in found.items()}


def fetch_advisories(
    transport: Transport, ids: Iterable[str], on_read: Callable[[], None] | None = None
) -> dict[str, Advisory]:
    """Get the details of each advisory.

    Args:
        transport: The HTTP client.
        ids: Advisory IDs. Repeats are fetched once.
        on_read: Called after each advisory is read, or ``None``.

    Returns:
        Each advisory, by ID.

    Raises:
        FetchError: An ID has characters an OSV ID never has, a request failed, or a response
            is not in the expected form.
    """
    advisories: dict[str, Advisory] = {}
    for advisory_id in sorted(set(ids)):
        if not ID_PATTERN.fullmatch(advisory_id):
            raise FetchError(
                f"OSV returned an advisory ID with unexpected characters: {advisory_id!r}"
            )
        data = transport.get(OSV_HOST, f"/v1/vulns/{quote(advisory_id, safe='')}")
        advisory = parse_advisory(advisory_id, data)
        advisories[advisory.id] = advisory
        if on_read is not None:
            on_read()
    return advisories


def active_ids(
    found: Mapping[Query, frozenset[str]], advisories: Mapping[str, Advisory]
) -> dict[Query, frozenset[str]]:
    """Remove withdrawn advisories from query results.

    Args:
        found: The advisory IDs for each query.
        advisories: The details of every ID in *found*.

    Returns:
        The IDs for each query that are not withdrawn.

    Raises:
        FetchError: An ID in *found* has no details in *advisories*.
    """
    missing = {i for ids in found.values() for i in ids} - advisories.keys()
    if missing:
        raise FetchError(f"No details were fetched for advisories: {', '.join(sorted(missing))}")
    return {
        query: frozenset(i for i in ids if not advisories[i].withdrawn)
        for query, ids in found.items()
    }


def parse_advisory(requested: str, data: Any) -> Advisory:
    """Read the parts of an OSV advisory the report uses.

    Args:
        requested: The ID that was requested.
        data: The parsed JSON response.

    Returns:
        The advisory.

    Raises:
        FetchError: The response is not an object, or is for another ID.
    """
    where = f"OSV advisory {requested}"
    if not isinstance(data, dict):
        raise FetchError(f"{where}: the response is not a JSON object")
    if data.get("id") != requested:
        raise FetchError(f"{where}: the response is for {data.get('id')!r}")
    aliases = data.get("aliases", [])
    if not isinstance(aliases, list) or not all(isinstance(a, str) for a in aliases):
        raise FetchError(f"{where}: 'aliases' is not a list of strings")
    summary = data.get("summary")
    if not isinstance(summary, str) or not summary.strip():
        details = data.get("details")
        summary = (
            details.strip().splitlines()[0] if isinstance(details, str) and details.strip() else ""
        )
    return Advisory(
        id=requested,
        aliases=tuple(aliases),
        summary=summary.strip(),
        withdrawn=bool(data.get("withdrawn")),
        fixed=tuple(_fixed_events(data.get("affected", []))),
    )


def _fixed_events(affected: Any) -> list[tuple[NormalizedName, str]]:
    """Collect the "fixed" events of every PyPI version range in an advisory.

    Ranges of other types, such as git commit ranges, are left out.

    Args:
        affected: The advisory's ``affected`` value.

    Returns:
        ``(package, version)`` for each event.
    """
    events: list[tuple[NormalizedName, str]] = []
    if not isinstance(affected, list):
        return events
    for entry in affected:
        package = entry.get("package") if isinstance(entry, dict) else None
        if not isinstance(package, dict) or package.get("ecosystem") != ECOSYSTEM:
            continue
        name = package.get("name")
        ranges = entry.get("ranges", [])
        if not isinstance(name, str) or not isinstance(ranges, list):
            continue
        for version_range in ranges:
            if not isinstance(version_range, dict) or version_range.get("type") != "ECOSYSTEM":
                continue
            for event in version_range.get("events", []):
                if isinstance(event, dict) and isinstance(event.get("fixed"), str):
                    events.append((canonicalize_name(name), event["fixed"]))
    return events


def _query_body(query: Query, token: str | None) -> dict[str, Any]:
    """Build the JSON for one query.

    Args:
        query: The question.
        token: The page token from the previous response, or ``None`` for the first page.

    Returns:
        The query object.
    """
    body: dict[str, Any] = {
        "package": {"name": query.name, "ecosystem": ECOSYSTEM},
        "version": query.version,
    }
    if token is not None:
        body["page_token"] = token
    return body


def _batch_results(data: Any, expected: int) -> list[dict[str, Any]]:
    """Check a querybatch response and return its results.

    Args:
        data: The parsed JSON response.
        expected: The number of queries sent.

    Returns:
        One result object per query, in query order.

    Raises:
        FetchError: The response is not in the expected form, or has the wrong number of
            results.
    """
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list) or not all(isinstance(r, dict) for r in results):
        raise FetchError("OSV querybatch: 'results' is not a list of objects")
    if len(results) != expected:
        raise FetchError(f"OSV querybatch: sent {expected} queries, got {len(results)} results")
    return results


def _result_ids(result: dict[str, Any]) -> list[str]:
    """Return the advisory IDs in one query result.

    Args:
        result: One element of the querybatch ``results`` list.

    Returns:
        The IDs.

    Raises:
        FetchError: The result is not in the expected form.
    """
    vulns = result.get("vulns", [])
    if not isinstance(vulns, list):
        raise FetchError("OSV querybatch: 'vulns' is not a list")
    ids: list[str] = []
    for vuln in vulns:
        advisory_id = vuln.get("id") if isinstance(vuln, dict) else None
        if not isinstance(advisory_id, str):
            raise FetchError("OSV querybatch: a result has no advisory ID")
        ids.append(advisory_id)
    return ids

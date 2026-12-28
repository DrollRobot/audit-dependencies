"""Tests for asking OSV about versions, and reading advisories."""

from __future__ import annotations

from typing import Any

import pytest
from packaging.utils import NormalizedName, canonicalize_name

from audit_dependencies.errors import FetchError
from audit_dependencies.osv import (
    BATCH_LIMIT,
    MAX_ROUNDS,
    Query,
    active_ids,
    fetch_advisories,
    parse_advisory,
    query_batch,
)
from tests._fakes import FakeIndex, advisory_record

pytestmark = pytest.mark.unit

NAME: NormalizedName = canonicalize_name("keyring")


class PagingIndex(FakeIndex):
    """An OSV that returns one more page, with a token, for one version."""

    def post(self, host: str, path: str, body: Any) -> Any:
        self.batches.append(body["queries"])
        results: list[dict[str, Any]] = []
        for query in body["queries"]:
            if query["version"] != "2.0":
                results.append({})
            elif "page_token" not in query:
                results.append({"vulns": [{"id": "GHSA-a"}], "next_page_token": "t1"})
            else:
                results.append({"vulns": [{"id": "GHSA-b"}]})
        return {"results": results}


class ScriptedIndex(FakeIndex):
    """An OSV whose querybatch returns a fixed response."""

    def __init__(self, response: Any) -> None:
        super().__init__()
        self.response = response

    def post(self, host: str, path: str, body: Any) -> Any:
        self.batches.append(body["queries"])
        return self.response


# --- query_batch --------------------------------------------------------------------------


def test_query_batch_returns_the_ids_for_each_query() -> None:
    index = FakeIndex()
    index.vulnerable(NAME, ["25.3"], "GHSA-x")

    found = query_batch(index, [Query(NAME, "25.0"), Query(NAME, "25.3")])

    assert found == {Query(NAME, "25.0"): frozenset(), Query(NAME, "25.3"): {"GHSA-x"}}
    assert index.batches[0][1] == {
        "package": {"name": "keyring", "ecosystem": "PyPI"},
        "version": "25.3",
    }


def test_query_batch_splits_requests_at_the_limit_and_sends_repeats_once() -> None:
    index = FakeIndex()
    queries = [Query(NAME, f"1.{n}") for n in range(2 * BATCH_LIMIT + 500)]

    query_batch(index, queries + queries[:10])

    assert [len(batch) for batch in index.batches] == [BATCH_LIMIT, BATCH_LIMIT, 500]


def test_query_batch_follows_page_tokens_for_only_those_queries() -> None:
    index = PagingIndex()

    found = query_batch(index, [Query(NAME, "1.0"), Query(NAME, "2.0")])

    assert found[Query(NAME, "2.0")] == {"GHSA-a", "GHSA-b"}
    assert len(index.batches) == 2
    assert index.batches[1] == [
        {"package": {"name": "keyring", "ecosystem": "PyPI"}, "version": "2.0", "page_token": "t1"}
    ]


def test_query_batch_stops_when_pages_never_end() -> None:
    index = ScriptedIndex({"results": [{"vulns": [], "next_page_token": "again"}]})

    with pytest.raises(FetchError, match="more than"):
        query_batch(index, [Query(NAME, "1.0")])

    assert len(index.batches) == MAX_ROUNDS


@pytest.mark.parametrize(
    ("response", "message"),
    [
        ({"results": []}, "sent 1 queries, got 0"),
        ({"other": 1}, "not a list of objects"),
        ({"results": [{"vulns": {}}]}, "'vulns' is not a list"),
        ({"results": [{"vulns": [{"modified": "x"}]}]}, "no advisory ID"),
        ({"results": [{"next_page_token": 5}]}, "not a string"),
    ],
)
def test_query_batch_rejects_malformed_responses(response: Any, message: str) -> None:
    with pytest.raises(FetchError, match=message):
        query_batch(ScriptedIndex(response), [Query(NAME, "1.0")])


# --- advisories ---------------------------------------------------------------------------


def test_parse_advisory_reads_aliases_summary_and_fixed_versions() -> None:
    record = advisory_record("GHSA-x", package="KeyRing", fixed=["25.4", "26.1"], aliases=["CVE-1"])
    record["affected"][0]["ranges"].append({"type": "GIT", "events": [{"fixed": "abc123"}]})

    advisory = parse_advisory("GHSA-x", record)

    assert advisory.aliases == ("CVE-1",)
    assert advisory.summary == "A problem"
    assert advisory.withdrawn is False
    assert advisory.fixed_versions(NAME) == ("25.4", "26.1")


def test_parse_advisory_falls_back_to_the_first_line_of_details() -> None:
    record = advisory_record("GHSA-x", summary="")
    record["details"] = "\nFirst line.\nSecond line."

    assert parse_advisory("GHSA-x", record).summary == "First line."


def test_parse_advisory_rejects_a_record_for_another_id() -> None:
    with pytest.raises(FetchError, match="is for 'GHSA-y'"):
        parse_advisory("GHSA-x", advisory_record("GHSA-y"))


def test_fetch_advisories_rejects_unexpected_characters_before_any_request() -> None:
    index = FakeIndex()

    with pytest.raises(FetchError, match="unexpected characters"):
        fetch_advisories(index, ["GHSA-x/../../secret"])

    assert index.requests == []


def test_fetch_advisories_reports_each_one_it_reads() -> None:
    index = FakeIndex()
    index.vulnerable(NAME, ["1.0"], "GHSA-a")
    index.vulnerable(NAME, ["1.0"], "GHSA-b")
    read: list[None] = []

    fetch_advisories(index, ["GHSA-a", "GHSA-b", "GHSA-a"], lambda: read.append(None))

    assert len(read) == 2


def test_active_ids_drops_withdrawn_advisories() -> None:
    index = FakeIndex()
    index.vulnerable(NAME, ["1.0"], "GHSA-live")
    index.vulnerable(NAME, ["1.0"], "GHSA-gone", withdrawn=True)
    found = query_batch(index, [Query(NAME, "1.0")])
    advisories = fetch_advisories(index, {"GHSA-live", "GHSA-gone"})

    assert active_ids(found, advisories) == {Query(NAME, "1.0"): {"GHSA-live"}}


def test_active_ids_fails_when_details_are_missing() -> None:
    with pytest.raises(FetchError, match="No details"):
        active_ids({Query(NAME, "1.0"): frozenset({"GHSA-x"})}, {})

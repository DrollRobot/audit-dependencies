"""Tests for the HTTPS client, with a fake connection in place of the network."""

from __future__ import annotations

import http.client
import json
from typing import Any, ClassVar

import pytest

from audit_dependencies import transport
from audit_dependencies.errors import FetchError
from audit_dependencies.transport import HttpsTransport

pytestmark = pytest.mark.unit


class FakeResponse:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self.body = body

    def read(self, amount: int | None = None) -> bytes:
        return self.body if amount is None else self.body[:amount]


class FakeConnection:
    """Replaces ``http.client.HTTPSConnection``. Answers from a shared script."""

    script: ClassVar[list[FakeResponse | Exception]] = []
    opened: ClassVar[list[str]] = []
    sent: ClassVar[list[dict[str, Any]]] = []

    def __init__(self, host: str, timeout: float, context: object) -> None:
        FakeConnection.opened.append(host)

    def request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        FakeConnection.sent.append(
            {"method": method, "path": path, "body": body, "headers": headers}
        )

    def getresponse(self) -> FakeResponse:
        item = FakeConnection.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def close(self) -> None:
        pass


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> type[FakeConnection]:
    FakeConnection.script = []
    FakeConnection.opened = []
    FakeConnection.sent = []
    monkeypatch.setattr(http.client, "HTTPSConnection", FakeConnection)
    return FakeConnection


def client(sleeps: list[float] | None = None) -> HttpsTransport:
    record = sleeps if sleeps is not None else []
    return HttpsTransport(sleep=record.append)


def ok(data: Any) -> FakeResponse:
    return FakeResponse(200, json.dumps(data).encode())


def test_other_hosts_are_refused(fake: type[FakeConnection]) -> None:
    with pytest.raises(FetchError, match="refusing"):
        client().get("example.com", "/")

    assert fake.opened == []


def test_get_returns_parsed_json_and_sends_fixed_headers(fake: type[FakeConnection]) -> None:
    fake.script = [ok({"a": 1})]

    assert client().get("pypi.org", "/simple/x/", {"Accept": "json"}) == {"a": 1}

    headers = fake.sent[0]["headers"]
    assert headers == {
        "User-Agent": "audit-dependencies",
        "Accept-Encoding": "identity",
        "Accept": "json",
    }


def test_post_sends_json(fake: type[FakeConnection]) -> None:
    fake.script = [ok({"results": []})]

    client().post("api.osv.dev", "/v1/querybatch", {"queries": []})

    assert fake.sent[0]["method"] == "POST"
    assert json.loads(fake.sent[0]["body"]) == {"queries": []}
    assert fake.sent[0]["headers"]["Content-Type"] == "application/json"


@pytest.mark.parametrize("status", [429, 503])
def test_busy_and_server_errors_are_tried_again(fake: type[FakeConnection], status: int) -> None:
    fake.script = [FakeResponse(status, b""), ok([1])]
    sleeps: list[float] = []

    assert client(sleeps).get("pypi.org", "/") == [1]
    assert sleeps == [1]


@pytest.mark.parametrize("status", [301, 404])
def test_other_statuses_fail_at_once(fake: type[FakeConnection], status: int) -> None:
    fake.script = [FakeResponse(status, b"")]

    with pytest.raises(FetchError, match=f"HTTP {status}") as caught:
        client().get("pypi.org", "/")

    assert caught.value.status == status
    assert len(fake.sent) == 1


def test_network_errors_fail_after_three_attempts(fake: type[FakeConnection]) -> None:
    fake.script = [OSError("down"), OSError("down"), OSError("down")]

    with pytest.raises(FetchError, match="after 3 attempts") as caught:
        client().get("pypi.org", "/")

    assert fake.opened == ["pypi.org"] * 3
    assert caught.value.next_step == transport.NETWORK_NEXT_STEP


def test_responses_over_the_size_limit_fail(
    fake: type[FakeConnection], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(transport, "MAX_BYTES", 4)
    fake.script = [FakeResponse(200, b"[1, 2, 3]")]

    with pytest.raises(FetchError, match="larger than"):
        client().get("pypi.org", "/")


def test_a_body_that_is_not_json_fails(fake: type[FakeConnection]) -> None:
    fake.script = [FakeResponse(200, b"<html>")]

    with pytest.raises(FetchError, match="not JSON"):
        client().get("pypi.org", "/")


def test_one_connection_is_kept_per_host(fake: type[FakeConnection]) -> None:
    fake.script = [ok(1), ok(2), ok(3)]
    https = client()

    https.get("pypi.org", "/a")
    https.get("pypi.org", "/b")
    https.get("api.osv.dev", "/c")
    https.close()

    assert fake.opened == ["pypi.org", "api.osv.dev"]

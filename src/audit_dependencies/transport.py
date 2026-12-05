"""HTTPS requests to pypi.org and api.osv.dev that return parsed JSON.

Rules every request follows:

- Only the two hosts in :data:`ALLOWED_HOSTS` are contacted.
- TLS certificates are checked against the system's trusted certificates.
- A redirect is an error. The response must be HTTP 200.
- A response larger than :data:`MAX_BYTES` is an error.
- A network error, HTTP 429 or HTTP 5xx is tried again, up to :data:`ATTEMPTS` times in all.

Any failure raises :class:`FetchError`. The audit never treats a failed request as "no data".
"""

from __future__ import annotations

import http.client
import json
import ssl
import time
from collections.abc import Callable, Mapping
from typing import Any, Protocol

from audit_dependencies.errors import FetchError

PYPI_HOST = "pypi.org"
OSV_HOST = "api.osv.dev"
ALLOWED_HOSTS = frozenset({PYPI_HOST, OSV_HOST})

TIMEOUT_SECONDS = 30
ATTEMPTS = 3
MAX_BYTES = 64 * 1024 * 1024
USER_AGENT = "audit-dependencies"

HTTP_OK = 200
HTTP_TOO_MANY_REQUESTS = 429
HTTP_SERVER_ERROR = 500

NETWORK_NEXT_STEP = (
    "Check the network connection, then run this command again. When the network works, "
    "PyPI or OSV is refusing or failing requests, so wait and run it again later."
)


class Transport(Protocol):
    """What the PyPI and OSV readers need from an HTTP client."""

    def get(self, host: str, path: str, headers: Mapping[str, str] | None = None) -> Any:
        """Send a GET request and return the parsed JSON response.

        Args:
            host: Host name, one of :data:`ALLOWED_HOSTS`.
            path: Request path, starting with ``/``.
            headers: Extra request headers.

        Returns:
            The parsed JSON body.
        """
        ...

    def post(self, host: str, path: str, body: Any) -> Any:
        """Send ``body`` as JSON in a POST request and return the parsed JSON response.

        Args:
            host: Host name, one of :data:`ALLOWED_HOSTS`.
            path: Request path, starting with ``/``.
            body: A value ``json.dumps`` accepts.

        Returns:
            The parsed JSON body.
        """
        ...


class HttpsTransport:
    """Sends requests over HTTPS, keeping one open connection per host."""

    def __init__(self, sleep: Callable[[float], None] = time.sleep) -> None:
        """Create the transport. No connection is opened until the first request.

        Args:
            sleep: Called with the number of seconds to wait before a new attempt.
        """
        self._context = ssl.create_default_context()
        self._connections: dict[str, http.client.HTTPSConnection] = {}
        self._sleep = sleep

    def get(self, host: str, path: str, headers: Mapping[str, str] | None = None) -> Any:
        """Send a GET request and return the parsed JSON response.

        Args:
            host: Host name, one of :data:`ALLOWED_HOSTS`.
            path: Request path, starting with ``/``.
            headers: Extra request headers.

        Returns:
            The parsed JSON body.

        Raises:
            FetchError: The request failed or the response is not JSON.
        """
        return self._send("GET", host, path, dict(headers or {}), None)

    def post(self, host: str, path: str, body: Any) -> Any:
        """Send ``body`` as JSON in a POST request and return the parsed JSON response.

        Args:
            host: Host name, one of :data:`ALLOWED_HOSTS`.
            path: Request path, starting with ``/``.
            body: A value ``json.dumps`` accepts.

        Returns:
            The parsed JSON body.

        Raises:
            FetchError: The request failed or the response is not JSON.
        """
        payload = json.dumps(body).encode("utf-8")
        return self._send("POST", host, path, {"Content-Type": "application/json"}, payload)

    def close(self) -> None:
        """Close every open connection."""
        for connection in self._connections.values():
            connection.close()
        self._connections.clear()

    def _send(
        self, method: str, host: str, path: str, headers: dict[str, str], payload: bytes | None
    ) -> Any:
        """Send one request, trying again after a network error, HTTP 429 or HTTP 5xx.

        Args:
            method: ``GET`` or ``POST``.
            host: Host name, one of :data:`ALLOWED_HOSTS`.
            path: Request path, starting with ``/``.
            headers: Request headers, without ``User-Agent`` and ``Accept-Encoding``.
            payload: Request body, or ``None``.

        Returns:
            The parsed JSON body.

        Raises:
            FetchError: The host is not allowed, every attempt failed, the response is not
                HTTP 200, the response is too large, or the body is not JSON.
        """
        if host not in ALLOWED_HOSTS:
            raise FetchError(f"refusing to contact {host}: it is not PyPI or OSV")
        url = f"https://{host}{path}"
        headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity", **headers}
        failure = ""
        for attempt in range(ATTEMPTS):
            if attempt:
                self._sleep(attempt)
            try:
                status, data = self._once(method, host, path, headers, payload)
            except (OSError, http.client.HTTPException) as error:
                self._drop(host)
                failure = f"{type(error).__name__}: {error}"
                continue
            if len(data) > MAX_BYTES:
                self._drop(host)
                raise FetchError(f"{url}: the response is larger than {MAX_BYTES} bytes")
            if status == HTTP_OK:
                try:
                    return json.loads(data)
                except ValueError as error:
                    raise FetchError(f"{url}: the response is not JSON") from error
            if status == HTTP_TOO_MANY_REQUESTS or status >= HTTP_SERVER_ERROR:
                failure = f"HTTP {status}"
                continue
            raise FetchError(f"{url}: HTTP {status}", status=status)
        raise FetchError(
            f"{url}: {failure} (after {ATTEMPTS} attempts)", next_step=NETWORK_NEXT_STEP
        )

    def _once(
        self, method: str, host: str, path: str, headers: dict[str, str], payload: bytes | None
    ) -> tuple[int, bytes]:
        """Send one request on the host's connection, opening the connection if needed.

        Args:
            method: ``GET`` or ``POST``.
            host: Host name.
            path: Request path.
            headers: Every request header.
            payload: Request body, or ``None``.

        Returns:
            The status code and at most ``MAX_BYTES + 1`` bytes of the body.
        """
        connection = self._connections.get(host)
        if connection is None:
            connection = http.client.HTTPSConnection(
                host, timeout=TIMEOUT_SECONDS, context=self._context
            )
            self._connections[host] = connection
        connection.request(method, path, body=payload, headers=headers)
        response = connection.getresponse()
        data = response.read(MAX_BYTES + 1)
        return response.status, data

    def _drop(self, host: str) -> None:
        """Close and forget the host's connection, so the next request opens a new one.

        Args:
            host: Host name.
        """
        connection = self._connections.pop(host, None)
        if connection is not None:
            connection.close()

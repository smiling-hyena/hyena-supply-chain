"""Production HTTPS transport with DNS pinning and no proxy inheritance."""

from __future__ import annotations

import http.client
import socket
import ssl
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from time import monotonic
from typing import Any, Protocol
from urllib.parse import urlsplit

from .fetch import CollectorSafetyError, FetchResponse


class SystemAddressResolver:
    """Resolve registry hosts; public-address enforcement remains in the policy layer."""

    def resolve(self, hostname: str) -> Iterable[str]:
        try:
            answers = socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise CollectorSafetyError("registry DNS resolution failed") from exc
        return sorted({str(answer[4][0]) for answer in answers})


class _Connection(Protocol):
    @property
    def sock(self) -> socket.socket | ssl.SSLSocket | None: ...

    def request(self, method: str, target: str, *, headers: dict[str, str]) -> None: ...

    def getresponse(self) -> Any: ...

    def close(self) -> None: ...


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, hostname: str, address: str, *, timeout: float) -> None:
        context = ssl.create_default_context()
        super().__init__(hostname, 443, timeout=timeout, context=context)
        self._pinned_address = address
        self._hyena_ssl_context = context

    def connect(self) -> None:
        raw_socket = socket.create_connection(
            (self._pinned_address, self.port),
            self.timeout,
        )
        self.sock = self._hyena_ssl_context.wrap_socket(raw_socket, server_hostname=self.host)


class _HttpConnectionAdapter:
    def __init__(self, connection: _PinnedHTTPSConnection) -> None:
        self._connection = connection

    @property
    def sock(self) -> socket.socket | ssl.SSLSocket | None:
        return self._connection.sock

    def request(self, method: str, target: str, *, headers: dict[str, str]) -> None:
        self._connection.request(method, target, headers=headers)

    def getresponse(self) -> http.client.HTTPResponse:
        return self._connection.getresponse()

    def close(self) -> None:
        self._connection.close()


ConnectionFactory = Callable[[str, str, float], _Connection]


def _default_connection_factory(hostname: str, address: str, timeout: float) -> _Connection:
    return _HttpConnectionAdapter(_PinnedHTTPSConnection(hostname, address, timeout=timeout))


@dataclass(slots=True)
class PinnedHttpsTransport:
    """Connect to a validated IP while retaining registry hostname TLS verification."""

    connection_factory: ConnectionFactory = _default_connection_factory
    chunk_size: int = 64 * 1024

    def open(
        self,
        url: str,
        *,
        validated_addresses: tuple[str, ...],
        connect_timeout_seconds: float,
        read_timeout_seconds: float,
        total_timeout_seconds: float,
    ) -> FetchResponse:
        if not validated_addresses:
            raise CollectorSafetyError("transport requires a validated registry address")
        parsed = urlsplit(url)
        hostname = parsed.hostname or ""
        if parsed.scheme.casefold() != "https" or not hostname:
            raise CollectorSafetyError("transport received an invalid HTTPS URL")
        target = parsed.path or "/"
        if parsed.query:
            target = f"{target}?{parsed.query}"

        started = monotonic()
        connection = self.connection_factory(
            hostname,
            validated_addresses[0],
            connect_timeout_seconds,
        )
        try:
            connection.request(
                "GET",
                target,
                headers={
                    "Host": hostname,
                    "Accept": "application/octet-stream, application/gzip, application/zip",
                    "Accept-Encoding": "identity",
                    "Connection": "close",
                    "User-Agent": "hyena-collector/0.1",
                },
            )
            response = connection.getresponse()
        except Exception:
            connection.close()
            raise

        closed = False

        def close() -> None:
            nonlocal closed
            if not closed:
                closed = True
                connection.close()

        def chunks() -> Iterable[bytes]:
            try:
                while True:
                    remaining = total_timeout_seconds - (monotonic() - started)
                    if remaining <= 0:
                        raise CollectorSafetyError("artifact download exceeded total timeout")
                    if connection.sock is not None:
                        connection.sock.settimeout(min(read_timeout_seconds, remaining))
                    try:
                        chunk = response.read(self.chunk_size)
                    except TimeoutError as exc:
                        raise CollectorSafetyError("artifact download read timed out") from exc
                    if not chunk:
                        break
                    yield chunk
            finally:
                close()

        return FetchResponse(
            status=response.status,
            headers=dict(response.getheaders()),
            chunks=chunks(),
            close=close,
        )

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

import pytest
from hyena_collector import (
    CollectorMode,
    CollectorSafetyError,
    FetchPolicy,
    FetchRequest,
    FetchResponse,
    PinnedHttpsTransport,
    fetch_artifact,
)
from hyena_contracts import Ecosystem, PackageRef
from hyena_pipeline import ArtifactLimitError, LocalArtifactStore


class FakeResolver:
    def __init__(self, values: dict[str, tuple[str, ...]]) -> None:
        self.values = values

    def resolve(self, hostname: str) -> Iterable[str]:
        return self.values[hostname]


class FakeTransport:
    def __init__(self, responses: list[FetchResponse]) -> None:
        self.responses = responses
        self.calls: list[tuple[str, tuple[str, ...]]] = []

    def open(
        self,
        url: str,
        *,
        validated_addresses: tuple[str, ...],
        connect_timeout_seconds: float,
        read_timeout_seconds: float,
        total_timeout_seconds: float,
    ) -> FetchResponse:
        assert min(connect_timeout_seconds, read_timeout_seconds, total_timeout_seconds) > 0
        self.calls.append((url, validated_addresses))
        return self.responses.pop(0)


def _request(contents: bytes) -> FetchRequest:
    return FetchRequest(
        analysis_id=uuid4(),
        package=PackageRef(
            ecosystem=Ecosystem.NPM,
            name="safe-fixture",
            version="1.0.0",
        ),
        filename="safe-fixture.tgz",
        media_type="application/gzip",
        download_url="https://registry.npmjs.org/safe-fixture/-/safe-fixture-1.0.0.tgz",
        expected_sha256=hashlib.sha256(contents).hexdigest(),
        expected_size=len(contents),
        source_metadata={
            "registry": "npm",
            "download_url": "https://synthetic.invalid/should-not-leak",
            "api_key": "not-a-real-secret",
        },
    )


def test_fetch_is_disabled_without_explicit_mode_and_approval(tmp_path: Path) -> None:
    transport = FakeTransport([])
    with pytest.raises(CollectorSafetyError, match="explicit mode and approval"):
        fetch_artifact(
            _request(b"fixture"),
            policy=FetchPolicy(),
            resolver=FakeResolver({}),
            transport=transport,
            store=LocalArtifactStore(tmp_path / "data" / "artifacts"),
        )
    assert transport.calls == []


def test_mock_fetch_pins_validated_address_and_sanitizes_metadata(tmp_path: Path) -> None:
    contents = b"synthetic package archive"
    transport = FakeTransport(
        [
            FetchResponse(
                status=200,
                headers={
                    "Content-Length": str(len(contents)),
                    "Content-Type": "application/gzip",
                },
                chunks=[contents[:5], contents[5:]],
            )
        ]
    )
    reference = fetch_artifact(
        _request(contents),
        policy=FetchPolicy(mode=CollectorMode.ARTIFACT_FETCH, fetch_approved=True),
        resolver=FakeResolver({"registry.npmjs.org": ("93.184.216.34",)}),
        transport=transport,
        store=LocalArtifactStore(tmp_path / "data" / "artifacts"),
    )

    assert transport.calls[0][1] == ("93.184.216.34",)
    assert reference.source_metadata == {"registry": "npm"}
    assert reference.artifact_uri.startswith("artifact://quarantine/sha256:")


def test_redirect_is_revalidated_and_private_destination_is_blocked(tmp_path: Path) -> None:
    transport = FakeTransport(
        [
            FetchResponse(
                status=302,
                headers={"Location": "https://pypi.org/private-artifact"},
                chunks=[],
            )
        ]
    )
    with pytest.raises(CollectorSafetyError, match="non-public"):
        fetch_artifact(
            _request(b"fixture"),
            policy=FetchPolicy(mode=CollectorMode.ARTIFACT_FETCH, fetch_approved=True),
            resolver=FakeResolver(
                {
                    "registry.npmjs.org": ("93.184.216.34",),
                    "pypi.org": ("169.254.169.254",),
                }
            ),
            transport=transport,
            store=LocalArtifactStore(tmp_path / "data" / "artifacts"),
        )
    assert len(transport.calls) == 1


def test_streaming_limit_removes_partial_artifact(tmp_path: Path) -> None:
    contents = b"123456789"
    transport = FakeTransport(
        [
            FetchResponse(
                status=200,
                headers={"Content-Type": "application/gzip"},
                chunks=[contents],
            )
        ]
    )
    with pytest.raises(ArtifactLimitError, match="maximum size"):
        fetch_artifact(
            replace(_request(contents), expected_size=None),
            policy=FetchPolicy(
                mode=CollectorMode.ARTIFACT_FETCH,
                fetch_approved=True,
                max_artifact_bytes=8,
            ),
            resolver=FakeResolver({"registry.npmjs.org": ("93.184.216.34",)}),
            transport=transport,
            store=LocalArtifactStore(
                tmp_path / "data" / "artifacts",
                max_artifact_bytes=8,
            ),
        )
    assert list((tmp_path / "data" / "artifacts" / ".partial").iterdir()) == []


def test_environment_activation_requires_exact_confirmation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HYENA_COLLECTOR_MODE", "artifact-fetch")
    monkeypatch.setenv("HYENA_COLLECTOR_FETCH_CONFIRM", "yes")
    assert FetchPolicy.from_env().fetch_approved is False
    monkeypatch.setenv("HYENA_COLLECTOR_FETCH_CONFIRM", "FETCH_APPROVED")
    assert FetchPolicy.from_env().fetch_approved is True


def test_production_transport_pins_ip_and_preserves_tls_host_without_network() -> None:
    calls: list[tuple[str, str, float]] = []

    class Response:
        status = 200

        def getheaders(self) -> list[tuple[str, str]]:
            return [("Content-Type", "application/gzip")]

        def read(self, amount: int) -> bytes:
            del amount
            return b""

    class Connection:
        sock = None

        def request(self, method: str, target: str, *, headers: dict[str, str]) -> None:
            assert method == "GET"
            assert target == "/fixture.tgz?x=1"
            assert headers["Host"] == "registry.npmjs.org"

        def getresponse(self) -> Response:
            return Response()

        def close(self) -> None:
            return None

    def factory(hostname: str, address: str, timeout: float) -> Connection:
        calls.append((hostname, address, timeout))
        return Connection()

    response = PinnedHttpsTransport(connection_factory=factory).open(
        "https://registry.npmjs.org/fixture.tgz?x=1",
        validated_addresses=("93.184.216.34",),
        connect_timeout_seconds=2,
        read_timeout_seconds=3,
        total_timeout_seconds=4,
    )
    assert list(response.chunks) == []
    assert calls == [("registry.npmjs.org", "93.184.216.34", 2)]


def test_a_wheel_response_type_is_accepted_and_recorded(tmp_path: Path) -> None:
    """files.pythonhosted.org labels wheels ``binary/octet-stream``.

    It is a non-standard synonym of ``application/octet-stream``, which was already
    allowed, so refusing it only cost every PyPI release that ships no sdist.
    """

    contents = b"synthetic wheel archive"
    transport = FakeTransport(
        [
            FetchResponse(
                status=200,
                headers={
                    "Content-Length": str(len(contents)),
                    "Content-Type": "binary/octet-stream",
                },
                chunks=[contents],
            )
        ]
    )
    reference = fetch_artifact(
        replace(_request(contents), media_type="application/octet-stream"),
        policy=FetchPolicy(mode=CollectorMode.ARTIFACT_FETCH, fetch_approved=True),
        resolver=FakeResolver({"registry.npmjs.org": ("93.184.216.34",)}),
        transport=transport,
        store=LocalArtifactStore(tmp_path / "data" / "artifacts"),
    )

    assert reference.media_type == "binary/octet-stream"


def test_a_refused_media_type_is_named_in_the_error(tmp_path: Path) -> None:
    """A collection ledger is read after the response is gone, so the refusal has to
    carry the value it refused -- otherwise the entry is a dead end."""

    transport = FakeTransport(
        [
            FetchResponse(
                status=200,
                headers={"Content-Type": "text/html"},
                chunks=[b"<html>"],
            )
        ]
    )
    with pytest.raises(CollectorSafetyError, match="'text/html'"):
        fetch_artifact(
            _request(b"fixture"),
            policy=FetchPolicy(mode=CollectorMode.ARTIFACT_FETCH, fetch_approved=True),
            resolver=FakeResolver({"registry.npmjs.org": ("93.184.216.34",)}),
            transport=transport,
            store=LocalArtifactStore(tmp_path / "data" / "artifacts"),
        )


def test_a_size_mismatch_reports_both_numbers(tmp_path: Path) -> None:
    contents = b"synthetic package archive"
    transport = FakeTransport(
        [
            FetchResponse(
                status=200,
                headers={
                    "Content-Length": "11",
                    "Content-Type": "application/gzip",
                },
                chunks=[contents],
            )
        ]
    )
    with pytest.raises(CollectorSafetyError, match=r"declared 11, expected 25"):
        fetch_artifact(
            _request(contents),
            policy=FetchPolicy(mode=CollectorMode.ARTIFACT_FETCH, fetch_approved=True),
            resolver=FakeResolver({"registry.npmjs.org": ("93.184.216.34",)}),
            transport=transport,
            store=LocalArtifactStore(tmp_path / "data" / "artifacts"),
        )

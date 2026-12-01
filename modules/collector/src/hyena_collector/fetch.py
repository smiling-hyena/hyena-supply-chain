"""Fail-closed artifact fetch boundary with no built-in live network transport."""

from __future__ import annotations

import ipaddress
import os
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol
from urllib.parse import urljoin, urlsplit
from uuid import UUID

from hyena_contracts import ArtifactReference, PackageRef
from hyena_pipeline import ArtifactStore


class CollectorMode(StrEnum):
    DISABLED = "disabled"
    METADATA_ONLY = "metadata-only"
    ARTIFACT_FETCH = "artifact-fetch"


class CollectorSafetyError(RuntimeError):
    """Collection was blocked because an explicit safety condition was not met."""


class ArtifactTooLarge(CollectorSafetyError):
    """The artifact is bigger than the download limit, by metadata or by header.

    A subclass, so everything that already catches ``CollectorSafetyError`` keeps
    catching this. It exists because the collect worker records a different artifact
    status for it (``OVERSIZE``) than for a refusal about hosts, redirects or media
    types (``FETCH_FAILED``), and picking that by matching on a message is how a
    message change becomes a silent behaviour change.

    Oversize drops must stay visible: an artifact row and a report.
    """


@dataclass(frozen=True, slots=True)
class FetchPolicy:
    mode: CollectorMode = CollectorMode.METADATA_ONLY
    fetch_approved: bool = False
    allowed_hosts: frozenset[str] = frozenset(
        {"registry.npmjs.org", "pypi.org", "files.pythonhosted.org"}
    )
    allowed_media_types: frozenset[str] = frozenset(
        {
            "application/gzip",
            "application/x-gzip",
            "application/zip",
            "application/octet-stream",
            # files.pythonhosted.org labels wheels with this non-standard synonym of
            # application/octet-stream, which is already allowed. Every PyPI package
            # whose release has no sdist failed the response check on it.
            "binary/octet-stream",
            # Some sdists come back typed by extension rather than as a generic blob.
            "application/x-tar",
        }
    )
    max_artifact_bytes: int = 100 * 1024 * 1024
    max_redirects: int = 3
    connect_timeout_seconds: float = 10.0
    read_timeout_seconds: float = 30.0
    total_timeout_seconds: float = 120.0

    def __post_init__(self) -> None:
        if self.max_artifact_bytes <= 0 or self.max_redirects < 0:
            raise ValueError("collector limits are invalid")
        if (
            min(
                self.connect_timeout_seconds,
                self.read_timeout_seconds,
                self.total_timeout_seconds,
            )
            <= 0
        ):
            raise ValueError("collector timeouts must be positive")

    @classmethod
    def from_env(cls) -> FetchPolicy:
        """Load the activation switch without allowing a truthy typo to enable fetching."""

        raw_mode = os.getenv("HYENA_COLLECTOR_MODE", CollectorMode.METADATA_ONLY.value)
        try:
            mode = CollectorMode(raw_mode)
        except ValueError as exc:
            raise CollectorSafetyError("collector mode is invalid") from exc
        return cls(
            mode=mode,
            fetch_approved=(os.getenv("HYENA_COLLECTOR_FETCH_CONFIRM") == "FETCH_APPROVED"),
        )


@dataclass(frozen=True, slots=True)
class FetchRequest:
    analysis_id: UUID
    package: PackageRef
    filename: str
    media_type: str
    download_url: str
    expected_sha256: str | None = None
    expected_size: int | None = None
    source_metadata: Mapping[str, object] | None = None


@dataclass(frozen=True, slots=True)
class FetchResponse:
    status: int
    headers: Mapping[str, str]
    chunks: Iterable[bytes]
    close: Callable[[], None] = lambda: None


class AddressResolver(Protocol):
    def resolve(self, hostname: str) -> Iterable[str]: ...


class FetchTransport(Protocol):
    """Injected transport that must connect only to one of ``validated_addresses``."""

    def open(
        self,
        url: str,
        *,
        validated_addresses: tuple[str, ...],
        connect_timeout_seconds: float,
        read_timeout_seconds: float,
        total_timeout_seconds: float,
    ) -> FetchResponse: ...


_SENSITIVE_METADATA_KEYS = {
    "api_key",
    "authorization",
    "credential",
    "download_url",
    "ground_truth",
    "malware_type",
    "password",
    "repository_path",
    "source_path",
    "token",
}


def _safe_metadata(value: Mapping[str, object] | None) -> dict[str, object]:
    if value is None:
        return {}
    return {
        str(key): item
        for key, item in value.items()
        if str(key).casefold() not in _SENSITIVE_METADATA_KEYS
        and not str(key).casefold().endswith(("_url", "_uri", "_path", "_key", "_token"))
        and isinstance(item, str | int | float | bool | type(None))
    }


def _validated_url(
    url: str,
    *,
    policy: FetchPolicy,
    resolver: AddressResolver,
) -> tuple[str, tuple[str, ...]]:
    parsed = urlsplit(url)
    if parsed.scheme.casefold() != "https":
        raise CollectorSafetyError("artifact URL must use HTTPS")
    if parsed.username is not None or parsed.password is not None:
        raise CollectorSafetyError("artifact URL userinfo is not allowed")
    if parsed.port not in (None, 443):
        raise CollectorSafetyError("artifact URL must use the standard HTTPS port")
    hostname = (parsed.hostname or "").casefold().rstrip(".")
    if hostname not in policy.allowed_hosts:
        raise CollectorSafetyError("artifact URL host is not on the registry allowlist")
    if parsed.fragment:
        raise CollectorSafetyError("artifact URL fragments are not allowed")

    addresses: list[str] = []
    for raw_address in resolver.resolve(hostname):
        try:
            address = ipaddress.ip_address(raw_address)
        except ValueError as error:
            raise CollectorSafetyError("registry DNS returned an invalid address") from error
        if not address.is_global:
            raise CollectorSafetyError("registry DNS resolved to a non-public address")
        addresses.append(address.compressed)
    if not addresses:
        raise CollectorSafetyError("registry DNS returned no validated address")
    return url, tuple(sorted(set(addresses)))


def _header(headers: Mapping[str, str], name: str) -> str | None:
    expected = name.casefold()
    return next((value for key, value in headers.items() if key.casefold() == expected), None)


def fetch_artifact(
    request: FetchRequest,
    *,
    policy: FetchPolicy,
    resolver: AddressResolver,
    transport: FetchTransport,
    store: ArtifactStore,
) -> ArtifactReference:
    """Fetch one approved registry artifact without following an unvalidated destination."""

    if policy.mode is not CollectorMode.ARTIFACT_FETCH or not policy.fetch_approved:
        raise CollectorSafetyError("artifact fetch requires explicit mode and approval")
    requested_type = request.media_type.casefold()
    if requested_type not in policy.allowed_media_types:
        raise CollectorSafetyError(f"artifact media type is not allowed: {requested_type!r}")
    if request.expected_size is not None and request.expected_size > policy.max_artifact_bytes:
        raise ArtifactTooLarge("artifact metadata exceeds the download size limit")

    url = request.download_url
    for redirect_count in range(policy.max_redirects + 1):
        validated_url, addresses = _validated_url(url, policy=policy, resolver=resolver)
        response = transport.open(
            validated_url,
            validated_addresses=addresses,
            connect_timeout_seconds=policy.connect_timeout_seconds,
            read_timeout_seconds=policy.read_timeout_seconds,
            total_timeout_seconds=policy.total_timeout_seconds,
        )
        if response.status in {301, 302, 303, 307, 308}:
            location = _header(response.headers, "location")
            response.close()
            if location is None or redirect_count == policy.max_redirects:
                raise CollectorSafetyError("artifact redirect limit exceeded")
            url = urljoin(validated_url, location)
            continue
        if response.status != 200:
            response.close()
            raise CollectorSafetyError("artifact registry returned a non-success status")

        content_length = _header(response.headers, "content-length")
        if content_length is not None:
            try:
                declared_size = int(content_length)
            except ValueError as error:
                response.close()
                raise CollectorSafetyError("artifact Content-Length is invalid") from error
            if declared_size < 0 or declared_size > policy.max_artifact_bytes:
                response.close()
                raise ArtifactTooLarge("artifact Content-Length exceeds the download limit")
            if request.expected_size is not None and declared_size != request.expected_size:
                response.close()
                raise CollectorSafetyError(
                    "artifact Content-Length does not match registry metadata: "
                    f"declared {declared_size}, expected {request.expected_size}"
                )

        content_type = _header(response.headers, "content-type") or request.media_type
        normalized_type = content_type.partition(";")[0].strip().casefold()
        if normalized_type not in policy.allowed_media_types:
            response.close()
            raise CollectorSafetyError(
                f"artifact response media type is not allowed: {normalized_type!r}"
            )
        try:
            return store.store_stream(
                analysis_id=request.analysis_id,
                package=request.package,
                filename=request.filename,
                media_type=normalized_type,
                chunks=response.chunks,
                expected_sha256=request.expected_sha256,
                expected_size=request.expected_size,
                source_metadata=_safe_metadata(request.source_metadata),
            )
        finally:
            response.close()
    raise CollectorSafetyError("artifact redirect limit exceeded")

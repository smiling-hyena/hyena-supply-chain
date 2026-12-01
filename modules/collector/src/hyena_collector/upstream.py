"""Boundary adapters for JSON exported by the standalone Collector."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from hyena_contracts import ArtifactManifest, RegistryEvent


class CollectorContractError(ValueError):
    """The standalone Collector emitted an invalid public contract."""


def parse_registry_event(payload: Mapping[str, Any]) -> RegistryEvent:
    try:
        return RegistryEvent.model_validate(dict(payload))
    except ValueError as exc:
        raise CollectorContractError(f"invalid Collector registry event: {exc}") from exc


def parse_artifact_manifest(payload: Mapping[str, Any]) -> ArtifactManifest:
    try:
        return ArtifactManifest.model_validate(dict(payload))
    except ValueError as exc:
        raise CollectorContractError(f"invalid Collector artifact manifest: {exc}") from exc


def parse_artifact_manifests(
    payloads: Iterable[Mapping[str, Any]],
) -> list[ArtifactManifest]:
    manifests = [parse_artifact_manifest(payload) for payload in payloads]
    artifact_ids = [manifest.artifact_id for manifest in manifests]
    if len(artifact_ids) != len(set(artifact_ids)):
        raise CollectorContractError("Collector export contains duplicate artifact IDs")
    return manifests

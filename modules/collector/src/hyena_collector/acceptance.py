"""Behavioral helpers the upstream collector must satisfy at cutover."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from uuid import NAMESPACE_URL, UUID, uuid5

from hyena_contracts import Ecosystem


@dataclass(frozen=True)
class NpmVersionObservation:
    version: str
    published_at: datetime | None


@dataclass(frozen=True)
class NpmVersionPartition:
    baseline: tuple[str, ...]
    updates: tuple[str, ...]
    unresolved: tuple[str, ...]


def checkpoint_position(checkpoint: dict[str, object]) -> int:
    """Extract a monotonic npm/PyPI position from the persisted checkpoint itself."""

    for key in ("seq", "serial", "position"):
        raw = checkpoint.get(key)
        if raw is None:
            continue
        try:
            return int(str(raw))
        except (TypeError, ValueError):
            digits = ""
            for character in str(raw):
                if not character.isdigit():
                    break
                digits += character
            return int(digits) if digits else 0
    return 0


def stale_partial_is_removable(
    artifact_id: str,
    *,
    modified_at: float,
    cutoff: float,
    active_lease_artifact_ids: set[str],
) -> bool:
    """Keep an old partial whenever a live pipeline lease still owns it."""

    return modified_at < cutoff and artifact_id not in active_lease_artifact_ids


def partition_npm_versions(
    observations: list[NpmVersionObservation], *, watch_started_at: datetime
) -> NpmVersionPartition:
    """Separate historical versions from versions published after the watch boundary.

    Missing publication timestamps are unresolved rather than silently marked as seen. The live
    collector must retry or preserve those observations for operator review.
    """

    if watch_started_at.tzinfo is None:
        raise ValueError("watch_started_at must be timezone-aware")
    baseline: list[str] = []
    updates: list[str] = []
    unresolved: list[str] = []
    for observation in observations:
        published_at = observation.published_at
        if published_at is None:
            unresolved.append(observation.version)
        elif published_at.tzinfo is None:
            raise ValueError("published_at must be timezone-aware")
        elif published_at < watch_started_at:
            baseline.append(observation.version)
        else:
            updates.append(observation.version)
    return NpmVersionPartition(tuple(baseline), tuple(updates), tuple(unresolved))


def artifact_id_for(
    *,
    ecosystem: Ecosystem,
    package_name: str,
    version: str,
    filename: str,
    registry_hash: str | None,
) -> UUID:
    """Create a retry-stable artifact identity without relying on a database sequence."""

    identity = "\0".join(
        (ecosystem.value, package_name, version, filename, registry_hash or "unknown")
    )
    return uuid5(NAMESPACE_URL, f"hyena:artifact:{identity}")

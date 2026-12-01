from __future__ import annotations

from datetime import UTC, datetime, timedelta

from hyena_collector import (
    NpmVersionObservation,
    artifact_id_for,
    checkpoint_position,
    partition_npm_versions,
    stale_partial_is_removable,
)
from hyena_contracts import Ecosystem


def test_first_npm_update_after_watch_boundary_is_not_baselined() -> None:
    watch_started = datetime(2026, 8, 20, 9, 0, tzinfo=UTC)
    observations = [
        NpmVersionObservation(f"{number}.0.0", watch_started - timedelta(days=number))
        for number in range(1, 5)
    ]
    observations.append(NpmVersionObservation("5.0.0", watch_started + timedelta(minutes=1)))

    result = partition_npm_versions(observations, watch_started_at=watch_started)

    assert result.baseline == ("1.0.0", "2.0.0", "3.0.0", "4.0.0")
    assert result.updates == ("5.0.0",)
    assert result.unresolved == ()


def test_missing_publish_time_is_not_silently_marked_seen() -> None:
    result = partition_npm_versions(
        [NpmVersionObservation("5.0.0", None)],
        watch_started_at=datetime(2026, 8, 20, tzinfo=UTC),
    )
    assert result.unresolved == ("5.0.0",)


def test_artifact_identity_is_stable_across_retries() -> None:
    arguments = {
        "ecosystem": Ecosystem.PYPI,
        "package_name": "example",
        "version": "1.0.0",
        "filename": "example-1.0.0-py3-none-any.whl",
        "registry_hash": "a" * 64,
    }
    assert artifact_id_for(**arguments) == artifact_id_for(**arguments)


def test_checkpoint_position_comes_from_the_checkpoint_payload() -> None:
    assert checkpoint_position({"seq": "123-cluster"}) == 123
    assert checkpoint_position({"serial": 456}) == 456
    assert checkpoint_position({"seq": "invalid"}) == 0


def test_active_lease_protects_an_old_partial() -> None:
    assert not stale_partial_is_removable(
        "active", modified_at=10, cutoff=20, active_lease_artifact_ids={"active"}
    )
    assert stale_partial_is_removable(
        "orphan", modified_at=10, cutoff=20, active_lease_artifact_ids={"active"}
    )

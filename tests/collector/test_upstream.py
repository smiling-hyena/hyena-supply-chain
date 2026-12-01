from __future__ import annotations

from uuid import uuid4

import pytest
from hyena_collector import CollectorContractError, parse_artifact_manifests


def _payload(artifact_id: str) -> dict[str, object]:
    return {
        "artifact_id": artifact_id,
        "source_event_id": "fixture:collector",
        "package": {"ecosystem": "pypi", "name": "safe", "version": "1.0"},
        "filename": "safe.whl",
        "distribution_type": "wheel",
        "download_url": "https://example.invalid/safe.whl",
    }


def test_team_collector_export_is_normalized_to_shared_contract() -> None:
    artifact_id = str(uuid4())
    manifests = parse_artifact_manifests([_payload(artifact_id)])
    assert str(manifests[0].artifact_id) == artifact_id


def test_team_collector_export_rejects_duplicate_artifact_ids() -> None:
    artifact_id = str(uuid4())
    with pytest.raises(CollectorContractError, match="duplicate"):
        parse_artifact_manifests([_payload(artifact_id), _payload(artifact_id)])

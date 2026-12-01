from __future__ import annotations

import hashlib
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from hyena_contracts import Ecosystem, PackageRef
from hyena_pipeline import (
    ArtifactIntegrityError,
    ArtifactLimitError,
    ArtifactStorageError,
    LocalArtifactStore,
    transfer_verified_artifact,
)


def _package() -> PackageRef:
    return PackageRef(ecosystem=Ecosystem.NPM, name="safe-fixture", version="1.0.0")


def test_local_artifact_store_atomically_verifies_and_deduplicates(tmp_path: Path) -> None:
    store = LocalArtifactStore(tmp_path / "data" / "artifacts", max_artifact_bytes=128)
    contents = b"synthetic archive bytes"
    digest = hashlib.sha256(contents).hexdigest()

    first = store.store_stream(
        analysis_id=uuid4(),
        package=_package(),
        filename="safe-fixture.tgz",
        media_type="application/gzip",
        chunks=[contents[:4], contents[4:]],
        expected_sha256=digest,
        expected_size=len(contents),
    )
    second = store.store_stream(
        analysis_id=uuid4(),
        package=_package(),
        filename="safe-fixture.tgz",
        media_type="application/gzip",
        chunks=[contents],
        expected_sha256=digest,
        expected_size=len(contents),
    )

    assert first.artifact_id == second.artifact_id == f"sha256:{digest}"
    assert store.read_bytes(first) == contents
    assert store.exists(second)


def test_local_artifact_store_rejects_unsafe_root_and_integrity_failures(
    tmp_path: Path,
) -> None:
    with pytest.raises(ArtifactStorageError, match="data/"):
        LocalArtifactStore(tmp_path / "quarantine")

    store = LocalArtifactStore(tmp_path / "data" / "artifacts", max_artifact_bytes=8)
    analysis_id = uuid4()
    with pytest.raises(ArtifactIntegrityError, match="SHA-256"):
        store.store_stream(
            analysis_id=analysis_id,
            package=_package(),
            filename="safe.tgz",
            media_type="application/gzip",
            chunks=[b"safe"],
            expected_sha256="0" * 64,
        )
    assert not (tmp_path / "data" / "artifacts" / ".partial" / f"{analysis_id}.partial").exists()

    with pytest.raises(ArtifactLimitError, match="maximum size"):
        store.store_stream(
            analysis_id=uuid4(),
            package=_package(),
            filename="safe.tgz",
            media_type="application/gzip",
            chunks=[b"123456789"],
        )


def test_local_artifact_store_quota_and_active_lease_partial_protection(tmp_path: Path) -> None:
    root = tmp_path / "data" / "artifacts"
    store = LocalArtifactStore(root, max_artifact_bytes=8, quota_bytes=8)
    store.store_stream(
        analysis_id=uuid4(),
        package=_package(),
        filename="one.tgz",
        media_type="application/gzip",
        chunks=[b"12345678"],
    )
    with pytest.raises(ArtifactLimitError, match="quota"):
        store.store_stream(
            analysis_id=uuid4(),
            package=_package(),
            filename="two.tgz",
            media_type="application/gzip",
            chunks=[b"x"],
        )

    active_id = uuid4()
    stale_id = uuid4()
    partial_root = root / ".partial"
    for analysis_id in (active_id, stale_id):
        path = partial_root / f"{analysis_id}.partial"
        path.write_bytes(b"partial")
        old = (datetime.now(UTC) - timedelta(days=2)).timestamp()
        os.utime(path, (old, old))

    removed = store.remove_stale_partials(
        older_than=datetime.now(UTC) - timedelta(days=1),
        active_analysis_ids={active_id},
    )

    assert removed == 1
    assert (partial_root / f"{active_id}.partial").exists()
    assert not (partial_root / f"{stale_id}.partial").exists()


def test_verified_transfer_rechecks_identity_at_destination(tmp_path: Path) -> None:
    source = LocalArtifactStore(tmp_path / "data" / "analysis-vm")
    destination = LocalArtifactStore(tmp_path / "data" / "dast-vm")
    contents = b"harmless synthetic transfer fixture"
    reference = source.store_stream(
        analysis_id=uuid4(),
        package=_package(),
        filename="fixture.tgz",
        media_type="application/gzip",
        chunks=[contents],
    )

    transferred = transfer_verified_artifact(source, destination, reference)

    assert transferred.artifact_id == reference.artifact_id
    assert destination.read_bytes(transferred) == contents
    assert not list((tmp_path / "data" / "dast-vm" / ".partial").iterdir())

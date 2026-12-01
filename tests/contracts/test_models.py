from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from hyena_contracts import (
    ArtifactIntegrityStatus,
    ArtifactManifest,
    ArtifactQuarantineStatus,
    ArtifactReference,
    ArtifactStatus,
    Ecosystem,
    LlmInput,
    PackageRef,
    ProducerInfo,
    RegistryEvent,
    RegistryEventType,
    SignalBundle,
    StageOutcome,
)
from pydantic import ValidationError


def test_registry_event_round_trip_preserves_raw_event_identity() -> None:
    event = RegistryEvent(
        source_event_id="pypi:12345",
        source_position="12345",
        event_type=RegistryEventType.ARTIFACT_ADDED,
        package=PackageRef(ecosystem=Ecosystem.PYPI, name="example", version="1.0.0"),
        published_at=datetime(2026, 8, 20, tzinfo=UTC),
        raw_payload={"action": "add source file example-1.0.0.tar.gz"},
    )

    decoded = RegistryEvent.model_validate_json(event.model_dump_json())

    assert decoded == event
    assert decoded.source_event_id == "pypi:12345"


def test_available_artifact_requires_hash_and_artifact_reference() -> None:
    with pytest.raises(ValidationError, match="sha256 and artifact_reference"):
        ArtifactManifest(
            source_event_id="npm:1",
            package=PackageRef(ecosystem=Ecosystem.NPM, name="example", version="1.0.0"),
            filename="example.tgz",
            distribution_type="tarball",
            download_url="https://registry.npmjs.org/example/-/example-1.0.0.tgz",
            status=ArtifactStatus.AVAILABLE,
        )


def test_content_addressed_artifact_reference_has_no_host_path() -> None:
    digest = "a" * 64
    value = ArtifactReference(
        artifact_id=f"sha256:{digest}",
        analysis_id=uuid4(),
        package=PackageRef(ecosystem=Ecosystem.NPM, name="safe-fixture", version="1.0.0"),
        filename="safe-fixture.tgz",
        media_type="application/gzip",
        size_bytes=12,
        sha256=digest,
        artifact_uri=f"artifact://quarantine/sha256:{digest}",
    )

    assert value.quarantine_status is ArtifactQuarantineStatus.QUARANTINED
    assert value.integrity_status is ArtifactIntegrityStatus.VERIFIED
    assert "C:" not in value.model_dump_json()


def test_artifact_reference_rejects_mismatched_hash_and_path_like_filename() -> None:
    digest = "a" * 64
    with pytest.raises(ValidationError, match="artifact_id must match"):
        ArtifactReference(
            artifact_id=f"sha256:{'b' * 64}",
            analysis_id=uuid4(),
            package=PackageRef(ecosystem=Ecosystem.PYPI, name="safe", version="1"),
            filename="safe.whl",
            media_type="application/zip",
            size_bytes=1,
            sha256=digest,
            artifact_uri=f"artifact://quarantine/sha256:{digest}",
        )
    with pytest.raises(ValidationError, match="plain basename"):
        ArtifactReference(
            artifact_id=f"sha256:{digest}",
            analysis_id=uuid4(),
            package=PackageRef(ecosystem=Ecosystem.PYPI, name="safe", version="1"),
            filename="../safe.whl",
            media_type="application/zip",
            size_bytes=1,
            sha256=digest,
            artifact_uri=f"artifact://quarantine/sha256:{digest}",
        )


def test_llm_input_accepts_failed_dast_without_hiding_error() -> None:
    artifact = ArtifactManifest(
        source_event_id="npm:1",
        package=PackageRef(ecosystem=Ecosystem.NPM, name="example", version="1.0.0"),
        filename="example.tgz",
        distribution_type="tarball",
        download_url="https://example.invalid/example.tgz",
    )
    producer = ProducerInfo(name="test", version="1")
    sast = SignalBundle(
        artifact_id=artifact.artifact_id,
        producer=producer,
        outcome=StageOutcome.SUCCEEDED,
    )
    dast = SignalBundle(
        artifact_id=artifact.artifact_id,
        producer=producer,
        outcome=StageOutcome.FAILED,
        error="sandbox failed",
    )

    value = LlmInput(artifact=artifact, sast_signals=sast, dast_signals=dast)

    assert value.dast_signals.outcome is StageOutcome.FAILED
    assert value.dast_signals.error == "sandbox failed"


def test_llm_input_accepts_explicitly_skipped_dast() -> None:
    artifact = ArtifactManifest(
        source_event_id="fixture:skipped",
        package=PackageRef(ecosystem=Ecosystem.PYPI, name="safe", version="1.0"),
        filename="safe.whl",
        distribution_type="wheel",
        download_url="https://example.invalid/safe.whl",
    )
    producer = ProducerInfo(name="test", version="1")
    sast = SignalBundle(
        artifact_id=artifact.artifact_id,
        producer=producer,
        outcome=StageOutcome.SUCCEEDED,
    )
    dast = SignalBundle(
        artifact_id=artifact.artifact_id,
        producer=producer,
        outcome=StageOutcome.SKIPPED,
        error="disabled",
    )

    assert LlmInput(artifact=artifact, sast_signals=sast, dast_signals=dast).dast_signals == dast


def test_signal_bundle_rejects_mismatched_signal_ids() -> None:
    from hyena_contracts import SignalEnvelope, SignalSeverity

    artifact_id = uuid4()
    producer = ProducerInfo(name="test", version="1")
    signal = SignalEnvelope(
        artifact_id=artifact_id,
        run_id=uuid4(),
        producer=producer,
        signal_type="dependency",
        severity=SignalSeverity.LOW,
        confidence=0.8,
        payload_schema="dependency/v1",
        payload={},
    )
    with pytest.raises(ValidationError, match="bundle run"):
        SignalBundle(
            artifact_id=artifact_id,
            producer=producer,
            outcome=StageOutcome.SUCCEEDED,
            signals=[signal],
        )


def test_llm_input_rejects_sast_dast_evidence_id_collision() -> None:
    from hyena_contracts import SignalEnvelope, SignalSeverity

    artifact = ArtifactManifest(
        source_event_id="fixture:collision",
        package=PackageRef(ecosystem=Ecosystem.NPM, name="safe", version="1.0"),
        filename="safe.tgz",
        distribution_type="tarball",
        download_url="https://example.invalid/safe.tgz",
    )
    producer = ProducerInfo(name="test", version="1")
    signal_id = uuid4()

    def bundle(name: str) -> SignalBundle:
        run_id = uuid4()
        return SignalBundle(
            run_id=run_id,
            artifact_id=artifact.artifact_id,
            producer=producer,
            outcome=StageOutcome.SUCCEEDED,
            signals=[
                SignalEnvelope(
                    signal_id=signal_id,
                    artifact_id=artifact.artifact_id,
                    run_id=run_id,
                    producer=producer,
                    signal_type=name,
                    severity=SignalSeverity.LOW,
                    confidence=1,
                    payload_schema="fixture/v1",
                    payload={},
                )
            ],
        )

    with pytest.raises(ValidationError, match="globally unique"):
        LlmInput(artifact=artifact, sast_signals=bundle("sast"), dast_signals=bundle("dast"))

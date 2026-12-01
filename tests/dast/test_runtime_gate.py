from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest
from hyena_contracts import (
    ArtifactManifest,
    DastInput,
    Ecosystem,
    FailureReasonCode,
    PackageRef,
    PreparedArtifact,
    ProducerInfo,
    SignalBundle,
    SignalEnvelope,
    SignalSeverity,
    StageOutcome,
)
from hyena_dast import (
    DastRuntimeConfig,
    DastSafetyProfile,
    SyntheticExecutor,
    analyze,
    evaluate_safety_profile,
    load_runtime_attestation,
    select_candidate,
)
from hyena_dast.storage import stage_artifact_reference
from hyena_pipeline import LocalArtifactStore, transfer_verified_artifact


def test_enabled_dast_requires_work_root_under_data(tmp_path: Path) -> None:
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    with pytest.raises(ValueError, match="data work root"):
        DastRuntimeConfig(runtime_root=runtime, execution_enabled=True)
    with pytest.raises(ValueError, match="under a data"):
        DastRuntimeConfig(
            runtime_root=runtime,
            work_root=tmp_path / "results",
            execution_enabled=True,
        )


def test_disabled_dast_does_not_require_runtime_or_work_root() -> None:
    config = DastRuntimeConfig(runtime_root=Path("missing"), execution_enabled=False)
    assert config.execution_enabled is False


def _profile(executor_name: str = "synthetic") -> DastSafetyProfile:
    return DastSafetyProfile(
        executor_name=executor_name,
        linux_runtime=True,
        isolation_runtime="gvisor",
        docker_socket_absent=True,
        mounts_restricted=True,
        artifact_read_only=True,
        non_root=True,
        capabilities_dropped=True,
        no_new_privileges=True,
        read_only_root=True,
        resource_limits=True,
        metadata_endpoint_blocked=True,
        credentials_absent=True,
        egress_blocked=True,
        sinkhole_only=True,
        per_run_network=True,
        per_run_workspace=True,
        cleanup_verified=True,
        synthetic_smoke_passed=True,
        approved_run_count=0,
        max_runs=1,
    )


def _dast_input(*, payload: dict[str, object] | None = None) -> DastInput:
    artifact = ArtifactManifest(
        source_event_id="fixture:1",
        package=PackageRef(ecosystem=Ecosystem.NPM, name="safe-fixture", version="1.0.0"),
        filename="safe-fixture.tgz",
        distribution_type="tarball",
        download_url="https://synthetic.invalid/safe-fixture.tgz",
    )
    producer = ProducerInfo(name="synthetic-sast", version="1")
    run_id = uuid4()
    signal = SignalEnvelope(
        artifact_id=artifact.artifact_id,
        run_id=run_id,
        producer=producer,
        signal_type="synthetic-risk",
        severity=SignalSeverity.HIGH,
        confidence=1,
        payload_schema="synthetic/v1",
        payload=payload or {"tier": "high_confidence"},
    )
    return DastInput(
        prepared_artifact=PreparedArtifact(
            artifact=artifact,
            outcome=StageOutcome.SUCCEEDED,
            extracted_root="file:///synthetic/not-opened",
        ),
        sast_signals=SignalBundle(
            run_id=run_id,
            artifact_id=artifact.artifact_id,
            producer=producer,
            outcome=StageOutcome.SUCCEEDED,
            signals=[signal],
        ),
    )


def test_dast_safety_gate_reports_every_missing_control() -> None:
    result = evaluate_safety_profile(
        DastSafetyProfile(executor_name="unapproved"),
        approved_executors=frozenset({"local-isolated"}),
    )

    assert result.allowed is False
    assert "docker_socket_absent" in result.failures
    assert "executor_not_approved" in result.failures
    assert "missing_run_limit" in result.failures


def test_enabled_dast_fails_closed_before_executor_when_attestation_is_missing(
    tmp_path: Path,
) -> None:
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    work_root = tmp_path / "data" / "dast"
    config = DastRuntimeConfig(
        runtime_root=runtime,
        work_root=work_root,
        execution_enabled=True,
        approved_executors=frozenset({"synthetic"}),
    )

    result = analyze(_dast_input(), config, executor=SyntheticExecutor())

    assert result.outcome is StageOutcome.BLOCKED
    assert result.error and result.error.startswith("safety_gate_failed:")
    assert result.reason_code is FailureReasonCode.SAFETY_GATE_FAILED
    assert result.reason_details


def test_runs_that_never_started_carry_a_reason_code(tmp_path: Path) -> None:
    disabled = analyze(_dast_input(), DastRuntimeConfig(runtime_root=Path("missing")))
    assert disabled.outcome is StageOutcome.SKIPPED
    assert disabled.reason_code is FailureReasonCode.EXECUTION_DISABLED

    runtime = tmp_path / "runtime"
    runtime.mkdir()
    config = DastRuntimeConfig(
        runtime_root=runtime,
        work_root=tmp_path / "data" / "dast",
        execution_enabled=True,
        approved_executors=frozenset({"synthetic"}),
        safety_profile=_profile(),
    )
    value = _dast_input()
    value = value.model_copy(
        update={"sast_signals": value.sast_signals.model_copy(update={"signals": []})}
    )
    skipped = analyze(value, config, executor=SyntheticExecutor())
    # The dashboard reads the codes, not the sentence in error.
    assert skipped.outcome is StageOutcome.SKIPPED
    assert skipped.reason_code is FailureReasonCode.NOT_ELIGIBLE
    assert skipped.reason_details == ["no_eligible_static_evidence"]


def test_synthetic_executor_runs_only_after_complete_safety_attestation(tmp_path: Path) -> None:
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    config = DastRuntimeConfig(
        runtime_root=runtime,
        work_root=tmp_path / "data" / "dast",
        execution_enabled=True,
        approved_executors=frozenset({"synthetic"}),
        safety_profile=_profile(),
    )

    result = analyze(_dast_input(), config, executor=SyntheticExecutor())

    assert result.outcome is StageOutcome.SKIPPED
    assert result.error == "synthetic executor performed no package execution"


def test_dast_stages_only_verified_reference_in_private_inbox(tmp_path: Path) -> None:
    package = PackageRef(ecosystem=Ecosystem.NPM, name="safe-fixture", version="1.0.0")
    store = LocalArtifactStore(tmp_path / "data" / "source-store")
    reference = store.store_stream(
        analysis_id=uuid4(),
        package=package,
        filename="safe-fixture.tgz",
        media_type="application/gzip",
        chunks=[b"harmless synthetic bytes"],
    )
    dast_store = LocalArtifactStore(tmp_path / "data" / "dast-store")
    transferred = transfer_verified_artifact(store, dast_store, reference)
    work_root = tmp_path / "data" / "dast-work"
    work_root.mkdir(parents=True)

    staged = stage_artifact_reference(
        transferred,
        store=dast_store,
        work_root=work_root,
    )

    assert staged.read_bytes() == b"harmless synthetic bytes"
    assert staged.parent.name == str(transferred.analysis_id)
    assert "transfer-inbox" in staged.parts


def test_dast_candidate_selection_rejects_evaluation_identity() -> None:
    value = _dast_input(payload={"tier": "high_confidence", "ground_truth": "malicious"})

    with pytest.raises(ValueError, match="forbidden evaluation identity"):
        select_candidate(value.sast_signals)


def _attestation(path: Path, *, generated_at: str, control: bool = True) -> Path:
    controls = {
        name: control
        for name in (
            "linux_runtime",
            "docker_socket_absent",
            "mounts_restricted",
            "artifact_read_only",
            "non_root",
            "capabilities_dropped",
            "no_new_privileges",
            "read_only_root",
            "resource_limits",
            "metadata_endpoint_blocked",
            "credentials_absent",
            "egress_blocked",
            "sinkhole_only",
            "per_run_network",
            "per_run_workspace",
            "cleanup_verified",
            "synthetic_smoke_passed",
        )
    }
    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "generated_at": generated_at,
                "environment": "dedicated-linux-dast-vm",
                "synthetic_only": True,
                "executor_name": "local-isolated",
                "isolation_runtime": "gvisor",
                "controls": controls,
            }
        ),
        encoding="utf-8",
    )
    return path


def test_machine_attestation_and_operator_run_limit_are_combined(tmp_path: Path) -> None:
    now = datetime(2026, 8, 26, 1, 0, tzinfo=UTC)
    path = _attestation(tmp_path / "attestation.json", generated_at=now.isoformat())

    profile = load_runtime_attestation(path, approved_run_count=0, max_runs=1, now=now)

    assert profile.synthetic_smoke_passed is True
    assert profile.approved_run_count == 0
    assert profile.max_runs == 1


def test_stale_machine_attestation_is_rejected(tmp_path: Path) -> None:
    now = datetime(2026, 8, 26, 1, 10, tzinfo=UTC)
    path = _attestation(
        tmp_path / "attestation.json",
        generated_at="2026-08-26T01:00:00+00:00",
    )

    with pytest.raises(ValueError, match="stale"):
        load_runtime_attestation(path, approved_run_count=0, max_runs=1, now=now)

from __future__ import annotations

import hashlib
import io
import tarfile
import zipfile
from pathlib import Path
from uuid import uuid4

import pytest
from hyena_contracts import (
    ArtifactManifest,
    ArtifactStatus,
    Ecosystem,
    PackageRef,
    StageOutcome,
)
from hyena_orchestrator import analyze_artifact
from hyena_pipeline import LocalArtifactStore


def test_orchestrator_emits_dashboard_ready_report_with_timings(tmp_path: Path) -> None:
    archive = tmp_path / "safe.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("package/index.js", "module.exports = 1;\n")
        handle.writestr("package/package.json", '{"name":"safe","version":"1.0.0"}\n')
    contents = archive.read_bytes()
    artifact_id = uuid4()
    package = PackageRef(ecosystem=Ecosystem.NPM, name="safe", version="1.0.0")
    store = LocalArtifactStore(tmp_path / "data" / "artifacts")
    reference = store.store_stream(
        analysis_id=artifact_id,
        package=package,
        filename=archive.name,
        media_type="application/zip",
        chunks=[contents],
    )
    artifact = ArtifactManifest(
        artifact_id=artifact_id,
        source_event_id="fixture:orchestrator",
        package=package,
        filename=archive.name,
        distribution_type="tarball",
        download_url="https://example.invalid/safe.tgz",
        size_bytes=len(contents),
        sha256=hashlib.sha256(contents).hexdigest(),
        artifact_reference=reference,
        status=ArtifactStatus.AVAILABLE,
    )

    report = analyze_artifact(artifact, tmp_path / "prepared", artifact_store=store)

    assert report.artifact.artifact_id == artifact.artifact_id
    assert report.raw_llm_verdict.verdict_id != report.final_verdict.verdict_id
    assert set(report.stage_timings_seconds) == {
        "prepare",
        "sast",
        "dast",
        "llm",
        "adjudication",
        "reporter",
    }
    assert report.limitations == ["DAST was skipped; no dynamic behavior was observed."]
    assert report.total_processing_seconds == sum(report.stage_timings_seconds.values())
    assert report.input_variant == "signal-context-v1"


def _make_artifact(tmp_path: Path, name: str, store: LocalArtifactStore) -> ArtifactManifest:
    archive = tmp_path / f"{name}.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("package/index.js", "module.exports = 1;\n")
        handle.writestr("package/package.json", f'{{"name":"{name}","version":"1.0.0"}}\n')
    contents = archive.read_bytes()
    artifact_id = uuid4()
    package = PackageRef(ecosystem=Ecosystem.NPM, name=name, version="1.0.0")
    reference = store.store_stream(
        analysis_id=artifact_id,
        package=package,
        filename=archive.name,
        media_type="application/zip",
        chunks=[contents],
    )
    return ArtifactManifest(
        artifact_id=artifact_id,
        source_event_id=f"fixture:{name}",
        package=package,
        filename=archive.name,
        distribution_type="tarball",
        download_url=f"https://example.invalid/{name}.tgz",
        size_bytes=len(contents),
        sha256=hashlib.sha256(contents).hexdigest(),
        artifact_reference=reference,
        status=ArtifactStatus.AVAILABLE,
    )


def test_analyze_batch_preserves_order_and_matches_single_call(tmp_path: Path) -> None:
    from hyena_orchestrator import analyze_batch

    store = LocalArtifactStore(tmp_path / "data" / "artifacts")
    artifacts = [_make_artifact(tmp_path, f"pkg{i}", store) for i in range(5)]
    items = [(artifact, tmp_path / f"prepared-{i}") for i, artifact in enumerate(artifacts)]

    reports = list(
        analyze_batch(
            list(items),
            artifact_store=store,
            llm_workers=2,
        )
    )

    # Same count, same order as the inputs.
    assert [r.artifact.artifact_id for r in reports] == [a.artifact_id for a in artifacts]
    # Each report is complete, exactly as the single-call path produces.
    for report in reports:
        assert set(report.stage_timings_seconds) == {
            "prepare",
            "sast",
            "dast",
            "llm",
            "adjudication",
            "reporter",
        }
        assert report.raw_llm_verdict.verdict_id != report.final_verdict.verdict_id
        assert report.total_processing_seconds == sum(report.stage_timings_seconds.values())


def test_analyze_batch_with_one_worker_is_sequential(tmp_path: Path) -> None:
    from hyena_orchestrator import analyze_batch

    store = LocalArtifactStore(tmp_path / "data" / "artifacts")
    artifacts = [_make_artifact(tmp_path, f"seq{i}", store) for i in range(3)]
    items = [(artifact, tmp_path / f"prep-{i}") for i, artifact in enumerate(artifacts)]

    reports = list(analyze_batch(items, artifact_store=store, llm_workers=1))
    assert [r.artifact.artifact_id for r in reports] == [a.artifact_id for a in artifacts]


def test_the_dast_config_is_handed_the_store_the_pipeline_is_reading(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A real executor stages the artifact out of the store before the sandbox runs.

    Callers pass the store to the orchestrator, not to the DAST config, so a config
    that arrived without one reached the executor empty and failed every eligible
    artifact with "DAST requires an injected private artifact store". The DAST call
    is intercepted here because eligibility, not this wiring, decides whether a
    benign fixture would reach an executor at all.
    """

    from hyena_contracts import DastInput, ProducerInfo, SignalBundle
    from hyena_dast import DastRuntimeConfig
    from hyena_orchestrator import analyze_artifact, service

    seen: list[DastRuntimeConfig | None] = []

    def capture(
        value: DastInput, config: DastRuntimeConfig | None, *, executor: object = None
    ) -> SignalBundle:
        seen.append(config)
        return SignalBundle(
            artifact_id=value.prepared_artifact.artifact.artifact_id,
            producer=ProducerInfo(name="capture", version="0.0.0"),
            outcome=StageOutcome.SKIPPED,
            error="captured without executing anything",
        )

    monkeypatch.setattr(service, "run_dast", capture)
    store = LocalArtifactStore(tmp_path / "data" / "artifacts")
    artifact = _make_artifact(tmp_path, "injected", store)
    runtime_root = tmp_path / "runtime"
    runtime_root.mkdir()

    analyze_artifact(
        artifact,
        tmp_path / "prepared",
        artifact_store=store,
        dast_config=DastRuntimeConfig(runtime_root=runtime_root),
    )

    assert seen and seen[0] is not None
    assert seen[0].artifact_store is store
    # Nothing else about the caller's config may be rewritten on the way through.
    assert seen[0].runtime_root == runtime_root
    assert seen[0].execution_enabled is False


def test_a_config_that_names_its_own_store_keeps_it(tmp_path: Path) -> None:
    from hyena_dast import DastRuntimeConfig
    from hyena_orchestrator.service import _with_artifact_store

    pipeline_store = LocalArtifactStore(tmp_path / "data" / "pipeline")
    private_store = LocalArtifactStore(tmp_path / "data" / "private")
    runtime_root = tmp_path / "runtime"
    runtime_root.mkdir()
    config = DastRuntimeConfig(runtime_root=runtime_root, artifact_store=private_store)

    kept = _with_artifact_store(config, pipeline_store)
    assert kept is not None and kept.artifact_store is private_store
    assert _with_artifact_store(None, pipeline_store) is None


def _unpackable_artifact(tmp_path: Path, store: LocalArtifactStore) -> ArtifactManifest:
    """An archive the preparer refuses to unpack.

    Two members whose paths differ only in case: on a case-insensitive filesystem the
    second would overwrite the first, so the preparer refuses rather than extract
    something that does not match what was published.
    """

    unpackable = tmp_path / "unpackable.tar.gz"
    with tarfile.open(unpackable, "w:gz") as handle:
        for name, body in (("package/Module.js", b"1"), ("package/module.js", b"2")):
            info = tarfile.TarInfo(name)
            info.size = len(body)
            handle.addfile(info, io.BytesIO(body))
    contents = unpackable.read_bytes()
    artifact_id = uuid4()
    package = PackageRef(ecosystem=Ecosystem.NPM, name="unpackable", version="1.0.0")
    reference = store.store_stream(
        analysis_id=artifact_id,
        package=package,
        filename=unpackable.name,
        media_type="application/gzip",
        chunks=[contents],
    )
    return ArtifactManifest(
        artifact_id=artifact_id,
        source_event_id="fixture:unpackable",
        package=package,
        filename=unpackable.name,
        distribution_type="npm-tarball",
        download_url="https://example.invalid/unpackable.tgz",
        size_bytes=len(contents),
        sha256=hashlib.sha256(contents).hexdigest(),
        artifact_reference=reference,
        status=ArtifactStatus.AVAILABLE,
    )


def test_one_unpackable_archive_does_not_end_the_batch(tmp_path: Path) -> None:
    """An archive the preparer refuses is a fact about one package, not a reason to stop.

    A batch run once aborted at one npm tarball and the
    remaining artifacts were never analyzed.
    """

    from hyena_orchestrator import analyze_batch

    store = LocalArtifactStore(tmp_path / "data" / "artifacts")
    items = [
        (_make_artifact(tmp_path, "before", store), tmp_path / "prepared-0"),
        (_unpackable_artifact(tmp_path, store), tmp_path / "prepared-1"),
        (_make_artifact(tmp_path, "after", store), tmp_path / "prepared-2"),
    ]
    failures: list[tuple[str, str]] = []

    reports = list(
        analyze_batch(
            items,
            artifact_store=store,
            llm_workers=1,
            on_failure=lambda artifact, reason: failures.append((artifact.package.name, reason)),
        )
    )

    # Both good artifacts are analyzed; the bad one is named, not silently dropped.
    assert [report.artifact.artifact_id for report in reports] == [
        items[0][0].artifact_id,
        items[2][0].artifact_id,
    ]
    assert len(failures) == 1
    assert failures[0][0] == "unpackable"
    assert "duplicate archive path" in failures[0][1]


def test_without_a_handler_the_batch_still_raises(tmp_path: Path) -> None:
    """Callers that pass no handler keep the old behavior: nothing is swallowed by
    default, so an unhandled artifact failure cannot pass unnoticed."""

    from hyena_orchestrator import analyze_batch
    from hyena_preparer import PreparationError

    store = LocalArtifactStore(tmp_path / "data" / "artifacts")
    items = [(_unpackable_artifact(tmp_path, store), tmp_path / "prepared")]

    with pytest.raises(PreparationError):
        list(analyze_batch(items, artifact_store=store, llm_workers=1))


def test_a_package_with_no_manifest_stops_before_dast(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An npm archive with no package.json anywhere fails
    SAST. It used to go on to DAST and the model, whose input refused the failed
    bundle, so every attempt ended in an error and the job left no report."""

    from hyena_orchestrator import SastFailed, service

    def never(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("DAST ran after SAST failed")

    monkeypatch.setattr(service, "run_dast", never)
    store = LocalArtifactStore(tmp_path / "data" / "artifacts")
    archive = tmp_path / "doomsday.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("doomsday/index.js", "module.exports = 1;\n")
    contents = archive.read_bytes()
    artifact_id = uuid4()
    package = PackageRef(ecosystem=Ecosystem.NPM, name="doomsday", version="1.0.0")
    artifact = ArtifactManifest(
        artifact_id=artifact_id,
        source_event_id="fixture:doomsday",
        package=package,
        filename=archive.name,
        distribution_type="tarball",
        download_url="https://example.invalid/doomsday.tgz",
        size_bytes=len(contents),
        sha256=hashlib.sha256(contents).hexdigest(),
        artifact_reference=store.store_stream(
            analysis_id=artifact_id,
            package=package,
            filename=archive.name,
            media_type="application/zip",
            chunks=[contents],
        ),
        status=ArtifactStatus.AVAILABLE,
    )

    with pytest.raises(SastFailed) as raised:
        analyze_artifact(artifact, tmp_path / "prepared", artifact_store=store)

    assert raised.value.bundle.outcome is StageOutcome.FAILED
    assert "package.json not found" in str(raised.value)

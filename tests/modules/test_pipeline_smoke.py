from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path
from uuid import uuid4

from hyena_contracts import (
    ArtifactManifest,
    ArtifactStatus,
    DastInput,
    Ecosystem,
    LlmInput,
    PackageRef,
    StageOutcome,
    VerdictLabel,
)
from hyena_dast import analyze as run_dast
from hyena_llm import decide
from hyena_pipeline import LocalArtifactStore
from hyena_preparer import prepare_artifact
from hyena_sast import analyze as run_sast


def test_safe_fixture_flows_through_all_module_contracts(tmp_path: Path) -> None:
    archive = tmp_path / "safe.tgz.zip"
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
        source_event_id="fixture:smoke",
        package=package,
        filename=archive.name,
        distribution_type="tarball",
        download_url="https://example.invalid/safe.tgz",
        size_bytes=len(contents),
        sha256=hashlib.sha256(contents).hexdigest(),
        artifact_reference=reference,
        status=ArtifactStatus.AVAILABLE,
    )

    prepared = prepare_artifact(artifact, tmp_path / "prepared", store=store)
    sast = run_sast(prepared)
    dast = run_dast(DastInput(prepared_artifact=prepared, sast_signals=sast))
    verdict = decide(LlmInput(artifact=artifact, sast_signals=sast, dast_signals=dast))

    assert verdict.label is VerdictLabel.INSUFFICIENT_EVIDENCE
    assert verdict.artifact_id == artifact.artifact_id
    # The clean fixture yields no findings; the coverage summary that says so still
    # travels, so "nothing was found" is distinguishable from "nothing was read".
    assert [signal.signal_type for signal in sast.signals] == ["sast-summary"]
    assert dast.signals == []
    assert dast.outcome is StageOutcome.SKIPPED

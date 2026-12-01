from __future__ import annotations

import copy
import gzip
import io
import json
import zipfile
from pathlib import Path

import pytest
from hyena_contracts import AnalysisReport, Evidence, Verdict, VerdictLabel
from hyena_pipeline import LocalArtifactStore
from hyena_pipeline.artifacts import ArtifactStorageError

from scripts.backfill_report_code_context import recover_context
from tests.llm.test_local import make_input


def _fixture(tmp_path: Path) -> tuple[Path, Path, dict]:
    value, signal = make_input()
    source = "function configure() {\n  return process.env.NODE_ENV;\n}\n"
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as package:
        package.writestr("package/package.json", '{"name":"safe","version":"1.0.0"}')
        package.writestr("package/index.js", source)
        package.writestr("package/never_execute.py", "raise AssertionError('must never execute')")
    store_root = tmp_path / "data" / "artifacts"
    reference = LocalArtifactStore(store_root).store_stream(
        analysis_id=value.artifact.artifact_id,
        package=value.artifact.package,
        filename="safe.zip",
        media_type="application/zip",
        chunks=[archive.getvalue()],
    )
    value.artifact = value.artifact.model_copy(
        update={
            "sha256": reference.sha256,
            "size_bytes": reference.size_bytes,
            "artifact_reference": reference,
        }
    )
    signal.evidence = [
        Evidence(
            kind="source",
            location="index.js",
            line_start=2,
            line_end=2,
            excerpt="return process.env.NODE_ENV;",
        )
    ]
    verdict = Verdict(
        artifact_id=value.artifact.artifact_id,
        label=VerdictLabel.INCONCLUSIVE,
        risk_score=0.1,
        confidence=0.1,
        rationale="synthetic verdict",
        producer=signal.producer,
        model_name="fixture",
        evidence_signal_ids=[signal.signal_id],
    )
    report = AnalysisReport(
        artifact=value.artifact,
        sast_signals=value.sast_signals,
        dast_signals=value.dast_signals,
        raw_llm_verdict=verdict,
        final_verdict=verdict,
    )
    data = report.model_dump(mode="json")
    data["evidence_basis"] = None
    path = tmp_path / "data" / "report.json"
    path.write_text(json.dumps(data))
    return path, store_root, data


@pytest.mark.parametrize("compressed", [False, True])
def test_recovery_only_adds_display_attachments(tmp_path: Path, compressed: bool):
    path, store, original = _fixture(tmp_path)
    if compressed:
        path = path.with_suffix(".json.gz")
        path.write_bytes(gzip.compress(json.dumps(original).encode()))
    before = path.read_bytes()
    work = tmp_path / "data" / "work"
    recovered = recover_context(path, store, work)
    context = recovered["sast_signals"]["signals"][0]["payload"]["code_contexts"][0]
    assert "return process.env.NODE_ENV;" in context["excerpt"]
    assert context["line_start"] == 1 and context["line_end"] == 3
    without_context = copy.deepcopy(recovered)
    without_context["sast_signals"]["signals"][0]["payload"].pop("code_contexts")
    assert without_context == original
    assert path.read_bytes() == before
    assert list(work.iterdir()) == []


def test_recovery_rejects_artifact_hash_mismatch(tmp_path: Path):
    path, store, original = _fixture(tmp_path)
    digest = original["artifact"]["sha256"]
    artifact = store / "quarantine" / digest
    artifact.chmod(0o600)
    raw = artifact.read_bytes()
    artifact.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
    with pytest.raises(ArtifactStorageError):
        recover_context(path, store, tmp_path / "data" / "work")
    assert json.loads(path.read_text()) == original


def test_recovery_requires_verified_artifact_identity(tmp_path: Path):
    path, store, original = _fixture(tmp_path)
    original["artifact"]["artifact_reference"] = None
    path.write_text(json.dumps(original))
    with pytest.raises(ValueError, match="artifact_reference"):
        recover_context(path, store, tmp_path / "data" / "work")

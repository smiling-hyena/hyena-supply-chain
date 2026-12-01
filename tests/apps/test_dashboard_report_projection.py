"""Large evidence snapshots must not be materialized just to make a summary row."""

from __future__ import annotations

import gzip
import json
import tracemalloc
from pathlib import Path
from uuid import uuid4

import pytest
from hyena_contracts import AnalysisReport
from hyena_dashboard_api.app import _summary_row
from hyena_dashboard_api.report_projection import load_summary_report

from tests.apps.test_dashboard_api import _write_report


@pytest.mark.parametrize("compressed", [False, True])
@pytest.mark.parametrize("label", ["benign", "suspicious", "malicious", "insufficient_evidence"])
def test_streamed_summary_matches_the_complete_report(tmp_path: Path, compressed: bool, label: str):
    _write_report(tmp_path, "report.json")
    original = json.loads((tmp_path / "report.json").read_bytes())
    original["final_verdict"]["label"] = label
    original["artifact"]["metadata"]["dashboard_sample"] = True
    original["artifact"]["metadata"]["unused_registry"] = {"nested": ["睜倀", None, False, 2**100]}
    for signal in original["sast_signals"]["signals"]:
        signal["payload"].update(
            tier="context",
            entry_point="import",
            unused="removed",
            code_contexts=[{"source": "ignored"}],
        )
    expected = _summary_row(AnalysisReport.model_validate(original))
    encoded = json.dumps(original, ensure_ascii=False, sort_keys=True).encode()
    path = tmp_path / ("sorted.json.gz" if compressed else "sorted.json")
    path.write_bytes(gzip.compress(encoded) if compressed else encoded)
    model, counts = load_summary_report(path)
    assert {**_summary_row(model), **counts} == expected
    assert model.artifact.metadata == {"dashboard_sample": True}
    assert all("code_contexts" not in signal.payload for signal in model.sast_signals.signals)


def test_ignored_snapshot_does_not_grow_the_summary_read_memory(tmp_path: Path):
    _write_report(tmp_path, "report.json")
    original = json.loads((tmp_path / "report.json").read_bytes())
    original["artifact"]["metadata"]["unused_registry"] = ["x" * 1024] * 24000
    path = tmp_path / "large.json"
    path.write_text(json.dumps(original))
    assert path.stat().st_size > 24_000_000
    tracemalloc.start()
    try:
        model, _ = load_summary_report(path)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert "unused_registry" not in model.artifact.metadata
    assert peak < 8 * 1024**2


@pytest.mark.parametrize("payload", [b'{"secret":"not logged"', b"{} {}", b"[]"])
def test_invalid_or_multiple_documents_are_rejected(tmp_path: Path, payload: bytes):
    path = tmp_path / "bad.json"
    path.write_bytes(payload)
    with pytest.raises(ValueError):
        load_summary_report(path)


def test_large_trace_keeps_exact_counts_and_validates_omitted_signal_references(tmp_path: Path):
    _write_report(tmp_path, "report.json")
    data = json.loads((tmp_path / "report.json").read_bytes())
    bundle = data["dast_signals"]
    bundle["outcome"], bundle["error"] = "succeeded", None
    ids = [str(uuid4()) for _ in range(250)]
    bundle["signals"] = [
        {
            "signal_id": sid,
            "artifact_id": bundle["artifact_id"],
            "run_id": bundle["run_id"],
            "producer": bundle["producer"],
            "signal_type": "dast.npm.code.base64_decode",
            "severity": "low",
            "confidence": 0.5,
            "payload_schema": "fixture.v1",
            "payload": {"detail": {"pid": 12, "caller_file": "fixture.js", "decoded": str(i)}},
        }
        for i, sid in enumerate(ids)
    ]
    data["final_verdict"]["evidence_signal_ids"] = [ids[-1]]
    path = tmp_path / "trace.json"
    path.write_text(json.dumps(data))
    full = AnalysisReport.model_validate(data)
    compact, counts = load_summary_report(path)
    assert len(compact.dast_signals.signals) == 1
    assert {**_summary_row(compact), **counts} == _summary_row(full)
    data["final_verdict"]["evidence_signal_ids"] = [str(uuid4())]
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="unknown signal"):
        load_summary_report(path)
    data["final_verdict"]["evidence_signal_ids"] = []
    bundle["signals"][-1]["run_id"] = str(uuid4())
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="identity mismatch"):
        load_summary_report(path)


def test_the_streamed_summary_keeps_what_the_review_queue_reads(tmp_path: Path):
    """The projection once dropped `severity_policy` and `phase`, so every dashboard
    row read the sandbox summary grade as missing."""

    _write_report(tmp_path, "report.json")
    original = json.loads((tmp_path / "report.json").read_bytes())
    original["final_verdict"]["label"] = "suspicious"
    bundle = original["dast_signals"]
    template = dict(original["sast_signals"]["signals"][0])

    def dast(signal_type: str, payload: dict) -> dict:
        return {
            **template,
            "signal_id": str(uuid4()),
            "artifact_id": bundle["artifact_id"],
            "run_id": bundle["run_id"],
            "producer": bundle["producer"],
            "signal_type": signal_type,
            "payload": payload,
        }

    bundle["signals"] = [
        dast("dast-summary", {"severity_policy": {"severity": "high"}}),
        dast("dast.npm.code.require", {"phase": "require_probe", "detail": {"pid": 70}}),
        dast("dast.npm.gvisor_strace.chmod_attempt", {"owner": "harness", "detail": {"pid": 80}}),
    ]
    bundle["outcome"] = "succeeded"
    expected = _summary_row(AnalysisReport.model_validate(original))
    assert expected["review_priority"] == "normal"
    path = tmp_path / "queue.json"
    path.write_text(json.dumps(original))
    model, counts = load_summary_report(path)
    row = {**_summary_row(model), **counts}
    owners = {s.payload.get("owner") for s in model.dast_signals.signals}
    assert "harness" in owners
    assert (row["review_priority"], row["review_score"]) == (
        expected["review_priority"],
        expected["review_score"],
    )

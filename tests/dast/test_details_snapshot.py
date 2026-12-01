"""Adapters attach bounded native detail snapshots without losing run identity."""

import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID

from hyena_contracts import DAST_DETAIL_SECTIONS, DAST_DETAILS_KEY, DastDetailsSnapshot, Ecosystem
from hyena_dast import details, npm_adapter, pypi_adapter

ARTIFACT_ID = UUID("00000000-0000-4000-8000-000000000011")
BUNDLE_RUN_ID = UUID("00000000-0000-4000-8000-000000000012")


def _write(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")


def test_npm_reads_only_the_nine_whitelisted_signal_files_and_preserves_coverage_fallback(
    tmp_path: Path,
):
    root = tmp_path / "logs"
    signals = root / "npm-run-1" / "signals"
    process = {"commands": [{"pid": 0, "argv": ["node", "fixture"]}]}
    coverage = {"results": [{"entry": "fixture-cli", "outcome": "returned"}]}
    _write(signals / "process_signals.json", process)
    _write(signals / "summary.json", {"require_probe": coverage})
    _write(signals / "unlisted.json", {"should_not": "be read"})

    snapshot = details.npm_details_snapshot(root, "npm-run-1", ARTIFACT_ID, BUNDLE_RUN_ID)

    assert snapshot.ecosystem is Ecosystem.NPM
    assert snapshot.source_run_id == "npm-run-1"
    assert snapshot.bundle_run_id == BUNDLE_RUN_ID
    assert snapshot.sections["process"].data == process
    assert snapshot.sections["coverage"].data == coverage
    assert set(snapshot.sections) == set(DAST_DETAIL_SECTIONS)
    assert snapshot.sections["filesystem"].status == "unavailable"
    assert snapshot.sections["filesystem"].reason == "npm detail file not found"
    assert "unlisted" not in snapshot.sections


def test_npm_prefers_require_probe_file_and_rejects_symlinks(tmp_path: Path):
    root = tmp_path / "logs"
    signals = root / "npm-run-2" / "signals"
    run_dir = signals.parent
    direct_coverage = {"results": [{"entry": "direct", "outcome": "returned"}]}
    fallback_coverage = {"results": [{"entry": "summary", "outcome": "exception"}]}
    _write(run_dir / "require-probe.json", direct_coverage)
    _write(signals / "summary.json", {"require_probe": fallback_coverage})
    outside = tmp_path / "external.json"
    _write(outside, {"must_not_read": True})
    (signals / "process_signals.json").symlink_to(outside)

    snapshot = details.npm_details_snapshot(root, "npm-run-2", ARTIFACT_ID, BUNDLE_RUN_ID)

    assert snapshot.sections["coverage"].data == direct_coverage
    assert snapshot.sections["process"].status == "unavailable"
    process_reason = snapshot.sections["process"].reason
    assert process_reason is not None
    assert "symlink" in process_reason


def test_npm_refuses_non_regular_detail_files_without_blocking(tmp_path: Path):
    root = tmp_path / "logs"
    signals = root / "npm-run-fifo" / "signals"
    signals.mkdir(parents=True)
    fifo = signals / "process_signals.json"
    os.mkfifo(fifo)

    snapshot = details.npm_details_snapshot(root, "npm-run-fifo", ARTIFACT_ID, BUNDLE_RUN_ID)

    assert snapshot.sections["process"].status == "unavailable"
    assert snapshot.sections["process"].reason == "detail file is not a regular file"
    assert snapshot.sections["process"].data is None


def test_npm_enforces_per_file_and_aggregate_read_budgets(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(details, "_MAX_FILE_BYTES", 128)
    monkeypatch.setattr(details, "_MAX_TOTAL_BYTES", 120)
    root = tmp_path / "logs"
    signals = root / "npm-run-3" / "signals"
    _write(signals / "process_signals.json", {"data": "a" * 35})
    _write(signals / "filesystem_signals.json", {"data": "b" * 35})
    (signals / "network_signals.json").write_text('"' + "c" * 160 + '"', encoding="utf-8")
    _write(signals / "env_signals.json", {"data": "d" * 35})

    snapshot = details.npm_details_snapshot(root, "npm-run-3", ARTIFACT_ID, BUNDLE_RUN_ID)

    assert snapshot.sections["process"].status == "available"
    assert snapshot.sections["filesystem"].status == "available"
    network_reason = snapshot.sections["network"].reason
    env_reason = snapshot.sections["env"].reason
    assert network_reason is not None
    assert env_reason is not None
    assert "4 MiB" not in network_reason  # small test limit is injected
    assert "128 byte limit" in network_reason
    assert "total limit" in env_reason


def test_pypi_uses_native_signal_sections_and_analysis_as_coverage_without_mutation():
    native_signals = {
        "process_signals": {"commands": [{"pid": 7, "argv": ["python", "fixture"]}]},
        "network_signals": {"dns_queries": [], "sinkholed_requests": [{"path": "/fixture"}]},
    }
    native_analysis = {
        "analysis_id": "pypi-analysis-id",
        "import_module": "fixture_pkg",
        "import_sweep": {"attempted": 2, "loaded": 1, "failed": 1},
        "called_functions": [{"path": "fixture_pkg.run", "outcome": "returned"}],
        "call_coverage": {"total": 1, "outcomes": {"returned": 1}},
    }
    before = json.dumps({"signals": native_signals, "analysis": native_analysis}, sort_keys=True)
    report = SimpleNamespace(
        analysis_id="pypi-analysis-id",
        signals=native_signals,
        analysis=native_analysis,
    )

    snapshot = details.pypi_details_snapshot(report, ARTIFACT_ID, BUNDLE_RUN_ID)

    assert snapshot.ecosystem is Ecosystem.PYPI
    assert snapshot.source_run_id == "pypi-analysis-id"
    assert snapshot.bundle_run_id == BUNDLE_RUN_ID
    assert snapshot.sections["process"].data == native_signals["process_signals"]
    assert snapshot.sections["network"].data == native_signals["network_signals"]
    assert snapshot.sections["coverage"].data == native_analysis
    assert snapshot.sections["filesystem"].status == "unavailable"
    assert (
        json.dumps({"signals": native_signals, "analysis": native_analysis}, sort_keys=True)
        == before
    )


def test_both_adapters_record_missing_source_as_unavailable(tmp_path: Path):
    npm = details.npm_details_snapshot(
        tmp_path / "no-logs", "missing-run", ARTIFACT_ID, BUNDLE_RUN_ID
    )
    pypi = details.pypi_details_snapshot(
        SimpleNamespace(analysis_id="pypi-empty", signals={}), ARTIFACT_ID, BUNDLE_RUN_ID
    )

    for snapshot in (npm, pypi):
        assert all(section.status == "unavailable" for section in snapshot.sections.values())
        assert all(
            section.data is None and section.reason for section in snapshot.sections.values()
        )


def test_npm_summary_envelope_carries_snapshot_with_distinct_run_ids(tmp_path: Path):
    artifact = tmp_path / "synthetic-placeholder.tgz"
    artifact.write_bytes(b"fixture bytes; injected runner does not execute these")
    work_root = tmp_path / "work"
    native_run_id = "synthetic-run-20260927"
    signals = work_root / "logs" / native_run_id / "signals"
    _write(
        signals / "summary.json",
        {
            "exit_code": "0",
            "install_succeeded": True,
            "require_or_import_succeeded": True,
            "counts": {},
        },
    )
    _write(signals / "process_signals.json", {"commands": [{"pid": 0, "argv": ["node"]}]})
    _write(
        work_root / "logs" / native_run_id / "require-probe.json",
        {"results": [{"module": "fixture"}]},
    )

    def runner(_npm_root, _sample_path, _work_root, _timeout):
        return subprocess.CompletedProcess(
            ["synthetic runner"], 0, stdout=f"[+] done: {native_run_id}\n", stderr=""
        )

    bundle = npm_adapter.build_npm_signal_bundle(
        artifact_path=artifact,
        artifact_id=ARTIFACT_ID,
        npm_root=tmp_path / "unused-npm-runtime",
        work_root=work_root,
        runner=runner,
    )

    snapshot = DastDetailsSnapshot.model_validate(bundle.signals[-1].payload[DAST_DETAILS_KEY])
    assert snapshot.artifact_id == ARTIFACT_ID
    assert snapshot.ecosystem is Ecosystem.NPM
    assert snapshot.source_run_id == native_run_id
    assert snapshot.bundle_run_id == bundle.run_id
    process_data = snapshot.sections["process"].data
    coverage_data = snapshot.sections["coverage"].data
    assert process_data is not None
    assert coverage_data is not None
    assert process_data["commands"][0]["pid"] == 0
    assert coverage_data["results"][0]["module"] == "fixture"


def test_pypi_summary_envelope_attaches_native_report_details_and_coverage(
    tmp_path: Path, monkeypatch
):
    native_analysis_id = "native-pypi-analysis-17"
    native_process = {"commands": [{"pid": 41, "exe": "python", "argv": ["python", "fixture"]}]}
    native_analysis = {
        "status": "completed",
        "duration_seconds": 1.0,
        "install_succeeded": True,
        "import_module": "fixture_pkg",
        "import_sweep": {"attempted": 1, "loaded": 1},
        "call_coverage": {"total": 1, "outcomes": {"returned": 1}},
    }
    # The PyPI adapter reads only report 2.0; a report without the
    # version is refused before any envelope is built.
    report = SimpleNamespace(
        schema_version="2.0",
        analysis_id=native_analysis_id,
        package={"ecosystem": "pypi", "name": "fixture", "version": "1.0"},
        analysis=native_analysis,
        sandbox={"network_mode": "restricted", "resource_limits_verified": True},
        summary={"risk_score": 0, "severity": "INFO", "findings": 0},
        stages=[SimpleNamespace(name="install", status="completed", exit_code=0)],
        findings=[],
        behavior={},
        filesystem_diff={"created": [], "modified": [], "deleted": []},
        resource_usage={},
        behavior_chains=[],
        collector_status={"pcap": "success (1 frame)", "gvisor": "active"},
        errors=[],
        signals={"process_signals": native_process},
    )
    monkeypatch.setattr(pypi_adapter, "_import_analyze_package", lambda _root: lambda **_kw: report)
    artifact = tmp_path / "synthetic-placeholder.whl"
    artifact.write_bytes(b"fixture bytes; injected analyzer does not open these")

    bundle = pypi_adapter.build_pypi_signal_bundle(
        artifact_path=artifact,
        artifact_id=ARTIFACT_ID,
        package_name="fixture",
        package_version="1.0",
        runtime_root=tmp_path,
        work_root=tmp_path / "data",
    )

    snapshot = DastDetailsSnapshot.model_validate(bundle.signals[-1].payload[DAST_DETAILS_KEY])
    assert snapshot.artifact_id == ARTIFACT_ID
    assert snapshot.ecosystem is Ecosystem.PYPI
    assert snapshot.source_run_id == native_analysis_id
    assert snapshot.bundle_run_id == bundle.run_id
    assert snapshot.sections["process"].data == native_process
    assert snapshot.sections["coverage"].data == native_analysis

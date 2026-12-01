"""DAST context reads only identity-checked snapshots or fixed retained paths."""

import json
import uuid
from pathlib import Path
from typing import Any

from hyena_contracts import Ecosystem, bounded_dast_snapshot
from hyena_dashboard_api.dast_context import report_dast_context

ARTIFACT = uuid.UUID("12345678-1234-5678-1234-567812345678")
BUNDLE_RUN = uuid.UUID("87654321-4321-8765-4321-876543218765")
NPM_RUN = "20260927-123456-7"


def report(ecosystem="npm", payload=None):
    return {
        "artifact": {
            "artifact_id": str(ARTIFACT),
            "package": {"ecosystem": ecosystem, "name": "sample_pkg", "version": "1.2.3"},
        },
        "dast_signals": {
            "artifact_id": str(ARTIFACT),
            "run_id": str(BUNDLE_RUN),
            "signals": [{"signal_type": "dast-summary", "payload": payload or {}}],
        },
    }


def all_sections(**provided):
    return {
        name: provided.get(name, {"recorded": True})
        for name in (
            "process",
            "filesystem",
            "network",
            "env",
            "code",
            "coverage",
            "timing",
            "evasion",
            "reputation",
            "correlations",
        )
    }


def test_embedded_snapshot_is_validated_against_artifact_ecosystem_and_bundle_run():
    payload: dict[str, Any] = {"run_id": NPM_RUN}
    value = report(payload=payload)
    payload["dast_details_snapshot"] = bounded_dast_snapshot(
        ARTIFACT, Ecosystem.NPM, NPM_RUN, BUNDLE_RUN, all_sections()
    ).model_dump(mode="json")
    result = report_dast_context(value)
    assert result["status"] == "available"
    assert result["source"] == "report"
    assert result["snapshot"]["sections"]["coverage"]["data"] == {"recorded": True}

    payload["dast_details_snapshot"]["bundle_run_id"] = str(uuid.uuid4())
    rejected = report_dast_context(value)
    assert rejected["status"] == "unavailable"
    assert rejected["reason"] == "snapshot_identity_or_schema_invalid"


def test_npm_retained_fixed_files_and_coverage_are_read_without_mutating_report(tmp_path):
    value = report(payload={"run_id": NPM_RUN})
    signals = tmp_path / str(ARTIFACT) / "logs" / NPM_RUN / "signals"
    signals.mkdir(parents=True)
    (signals / "summary.json").write_text(
        json.dumps(
            {
                "run_id": NPM_RUN,
                "require_probe": {"called_functions": ["x.y"]},
                "install_succeeded": False,
            }
        )
    )
    (signals.parent / "require-probe.json").write_text(
        json.dumps({"called_functions": ["probe.actual"]})
    )
    (signals / "process_signals.json").write_text(json.dumps({"events": [{"pid": 0}]}))
    before = json.dumps(value)
    result = report_dast_context(value, tmp_path)
    assert result["source"] == "retained_artifacts"
    assert result["snapshot"]["sections"]["process"]["data"] == {"events": [{"pid": 0}]}
    coverage = result["snapshot"]["sections"]["coverage"]["data"]
    assert coverage["require_probe"] == {"called_functions": ["probe.actual"]}
    assert coverage["install_succeeded"] is False
    assert json.dumps(value) == before


def test_npm_run_id_mismatch_and_symlink_artifact_are_unavailable(tmp_path):
    value = report(payload={"run_id": NPM_RUN})
    run = tmp_path / str(ARTIFACT) / "logs" / NPM_RUN
    (run / "signals").mkdir(parents=True)
    (run / "signals" / "summary.json").write_text(json.dumps({"run_id": "20260927-000000-8"}))
    assert report_dast_context(value, tmp_path)["reason"] == "run_identity_mismatch"

    other = tmp_path / "elsewhere"
    other.mkdir()
    root = tmp_path / "symlink-root"
    root.symlink_to(other, target_is_directory=True)
    assert report_dast_context(value, root)["status"] == "unavailable"


def test_pypi_retained_requires_package_identity_and_timestamped_event_anchor(tmp_path):
    event = {
        "timestamp": "2026-09-27T12:00:00Z",
        "source": "runtime",
        "category": "process",
        "type": "process_start",
        "stage": "install",
        "pid": 21,
        "ppid": 1,
        "data": {"command": "setup.py"},
    }
    value = report("pypi", payload={"detail": event})
    result_path = tmp_path / str(ARTIFACT) / "results" / f"{ARTIFACT}.json"
    result_path.parent.mkdir(parents=True)
    native = {
        "analysis_id": "native-run-1",
        "package": {"ecosystem": "pypi", "name": "sample-pkg", "version": "1.2.3"},
        "behavior": {"processes": [event]},
        "signals": {"process_signals": {"events": [event]}},
        "analysis": {"imports": ["os"]},
    }
    result_path.write_text(json.dumps(native))
    result = report_dast_context(value, tmp_path)
    assert result["status"] == "partial"
    assert result["source"] == "retained_artifacts"
    assert result["snapshot"]["source_run_id"] == "native-run-1"
    assert result["snapshot"]["sections"]["coverage"]["data"] == {"imports": ["os"]}

    native["behavior"]["processes"] = []
    result_path.write_text(json.dumps(native))
    assert report_dast_context(value, tmp_path)["reason"] == "identity_unverified"


def test_pypi_native_analysis_id_is_checked_when_report_has_one(tmp_path):
    value = report("pypi", payload={"analysis_id": "expected"})
    path = tmp_path / str(ARTIFACT) / "results" / f"{ARTIFACT}.json"
    path.parent.mkdir(parents=True)
    path.write_text(
        json.dumps(
            {
                "analysis_id": "other",
                "package": {"ecosystem": "pypi", "name": "sample-pkg", "version": "1.2.3"},
                "signals": {},
                "analysis": {},
            }
        )
    )
    assert report_dast_context(value, tmp_path)["reason"] == "run_identity_mismatch"


def test_invalid_or_missing_provenance_never_returns_unverified_snapshot():
    assert report_dast_context({})["snapshot"] is None
    value = report(payload={"run_id": "../../escape"})
    assert report_dast_context(value, Path("/tmp"))["reason"] == "native_run_id_missing"


def test_embedded_snapshot_rejects_wrong_source_run_id():
    value = report(payload={"run_id": NPM_RUN})
    value["dast_signals"]["signals"][0]["payload"]["dast_details_snapshot"] = bounded_dast_snapshot(
        ARTIFACT, Ecosystem.NPM, "20260927-123456-8", BUNDLE_RUN, all_sections()
    ).model_dump(mode="json")
    assert report_dast_context(value)["status"] == "unavailable"

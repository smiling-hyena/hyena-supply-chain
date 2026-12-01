"""Real analyzer output must select the exact pinned implementation that emitted it."""

from __future__ import annotations

import copy
import hashlib

from hyena_contracts import Ecosystem, FileEntry
from hyena_dashboard_api.rule_source import report_rule_source
from hyena_sast import analyze

from tests.sast.test_analyzer import prepared_for, write_package


def _report(bundle, ecosystem="npm"):
    return {
        "artifact": {"package": {"ecosystem": ecosystem}},
        "sast_signals": bundle.model_dump(mode="json"),
    }


def _primary(result):
    assert result["status"] == "available"
    return "\n".join(section["code"] for section in result["primary_sections"])


def test_two_lifecycle_findings_in_one_package_bind_to_different_paths(tmp_path):
    root = write_package(
        tmp_path,
        scripts={"postinstall": "node index.js"},
        files={
            "binding.gyp": '{"targets": []}',
            "index.js": "const ready = true;\n",
        },
    )
    report = _report(analyze(prepared_for(root)))
    triggers = [
        s
        for s in report["sast_signals"]["signals"]
        if s["signal_type"] == "install-lifecycle-trigger"
    ]
    assert len(triggers) == 2
    explicit = next(s for s in triggers if s["payload"]["via"] == "postinstall")
    implicit = next(s for s in triggers if s["payload"]["via"] == "npm implicit install")
    before = copy.deepcopy(report)
    for _ in range(2):  # Also exercise shared cached source descriptions.
        node_gyp = report_rule_source(report, implicit["signal_id"])
        postinstall = report_rule_source(report, explicit["signal_id"])
        assert node_gyp["path_basis"] == postinstall["path_basis"] == "recorded"
        assert "def has_implicit_node_gyp" in _primary(node_gyp)
        assert "def extract_install_scripts" in _primary(postinstall)
        assert "has_implicit_node_gyp" not in _primary(postinstall)
        assert "BINDING_GYP" not in _primary(postinstall)
    assert report == before

    # Old reports can use recorded evidence, with the weaker basis stated explicitly.
    explicit["payload"].pop("rule_origin")
    legacy = report_rule_source(report, explicit["signal_id"])
    assert legacy["path_basis"] == "metadata"
    assert "has_implicit_node_gyp" not in _primary(legacy)
    explicit["payload"].pop("via")
    explicit["payload"].pop("entry_point")
    explicit["evidence"] = []
    unknown = report_rule_source(report, explicit["signal_id"])
    assert not unknown["path_identified"]
    assert unknown["path_basis"] == "unknown"


def test_unmatched_recorded_location_never_falls_back_to_metadata(tmp_path):
    root = write_package(
        tmp_path,
        scripts={"postinstall": "node index.js"},
        files={"index.js": "const ready = true;\n"},
    )
    report = _report(analyze(prepared_for(root)))
    signal = next(
        s
        for s in report["sast_signals"]["signals"]
        if s["signal_type"] == "install-lifecycle-trigger"
    )
    signal["payload"]["rule_origin"] = [{"file": "analyzer.py", "line": 999999}]
    result = report_rule_source(report, signal["signal_id"])
    assert result["path_basis"] == "unmatched_origin"
    assert not result["path_identified"]


def test_data_driven_npm_rule_keeps_pattern_declaration_origin(tmp_path):
    root = write_package(
        tmp_path,
        scripts={"postinstall": "node index.js"},
        files={
            "index.js": "function configure() { return process.env.NODE_ENV; }\n",
        },
    )
    report = _report(analyze(prepared_for(root)))
    signal = next(
        s for s in report["sast_signals"]["signals"] if s["signal_type"] == "reads-env-vars"
    )
    assert signal["payload"]["rule_origin"][0]["file"] == "npm_patterns.py"
    result = report_rule_source(report, signal["signal_id"])
    assert result["path_basis"] == "recorded"
    assert 'id="reads-env-vars"' in _primary(result)


def test_pypi_rule_origin_is_captured_at_actual_finding_creation(tmp_path):
    root = tmp_path / "python"
    root.mkdir()
    source = b"import os\ntoken = os.getenv('PYPI_API_TOKEN')\n"
    (root / "sample.py").write_bytes(source)
    prepared = prepared_for(root, Ecosystem.PYPI)
    prepared.files = [
        FileEntry(
            path="sample.py", size_bytes=len(source), sha256=hashlib.sha256(source).hexdigest()
        )
    ]
    report = _report(analyze(prepared), "pypi")
    signal = next(
        s for s in report["sast_signals"]["signals"] if s["signal_type"] == "py-reads-secret-env"
    )
    assert signal["payload"]["rule_origin"][0]["file"] == "pypi.py"
    result = report_rule_source(report, signal["signal_id"])
    assert result["path_basis"] == "recorded"
    assert "py-reads-secret-env" in _primary(result)


def test_dynamic_pypi_rule_identifier_resolves_recorded_constructor(tmp_path):
    # A URL in a string is only static test data; it is never contacted.
    root = tmp_path / "python"
    root.mkdir()
    source = b"documentation = 'https://preview.workers.dev/docs'\n"
    (root / "sample.py").write_bytes(source)
    prepared = prepared_for(root, Ecosystem.PYPI)
    prepared.files = [
        FileEntry(
            path="sample.py", size_bytes=len(source), sha256=hashlib.sha256(source).hexdigest()
        )
    ]
    report = _report(analyze(prepared), "pypi")
    signal = next(
        s
        for s in report["sast_signals"]["signals"]
        if s["signal_type"] == "py-cloudflare-workers-endpoint"
    )
    result = report_rule_source(report, signal["signal_id"])
    assert result["path_basis"] == "recorded"
    implementation = _primary(result)
    assert "rule_id=rule_id" in implementation
    assert "_url_threat(url)" in implementation
    classifier = next(s for s in result["sections"] if s["title"] == "_url_threat")
    assert "workers.dev" in classifier["code"]

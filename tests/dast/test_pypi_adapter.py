from __future__ import annotations

import dataclasses
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
from hyena_contracts import (
    EntryPointKind,
    FailureReasonCode,
    ProducerInfo,
    SignalSeverity,
    StageOutcome,
)
from hyena_dast import npm_adapter, pypi_adapter

_RUNTIME_ROOT = Path(__file__).resolve().parents[2] / "modules" / "dast" / "runtime"


@pytest.fixture(autouse=True)
def _demo_runtime_layout(monkeypatch):
    """The upstream repo keeps npm/ and PyPI/ at its root; here they sit under
    modules/dast/runtime, which the adapter finds through HYENA_DAST_RUNTIME_ROOT
    (deployments set the same). A test that passes runtime_root explicitly still wins."""
    monkeypatch.setenv("HYENA_DAST_RUNTIME_ROOT", str(_RUNTIME_ROOT))


def _without_routing(signals):
    return [s for s in signals if s.signal_type != "dast.pypi.runtime-routing"]


def test_remote_route_payload_rehydrates_the_shared_runtime_type() -> None:
    route = pypi_adapter.platform_verdict_from_payload(
        {
            "target": "windows",
            "tier": "T3",
            "reason": "distribution tagged win_amd64",
            "signal_type": "py-windows-only-execution",
            "evidence": [
                {
                    "file": "sample-1.0-cp312-cp312-win_amd64.whl",
                    "line": 0,
                    "marker": "win_amd64",
                    "excerpt": "sample-1.0-cp312-cp312-win_amd64.whl",
                }
            ],
        },
        _RUNTIME_ROOT,
    )

    assert route.target == "windows"
    assert route.evidence[0].marker == "win_amd64"
    assert route.as_payload()["signal_type"] == "py-windows-only-execution"


def test_remote_route_payload_rejects_unknown_targets() -> None:
    with pytest.raises(ValueError, match="invalid remote PyPI platform target"):
        pypi_adapter.platform_verdict_from_payload(
            {"target": "browser", "reason": "untrusted response"}, _RUNTIME_ROOT
        )


def test_failed_install_cannot_be_reported_as_success(tmp_path, monkeypatch) -> None:
    report = SimpleNamespace(
        schema_version="2.0",
        analysis={"status": "completed"},
        errors=[],
        stages=[
            SimpleNamespace(
                name="install",
                status="failed",
                stderr="offline build backend unavailable",
            )
        ],
        summary={"severity": "INFO"},
    )
    monkeypatch.setattr(
        pypi_adapter, "_import_analyze_package", lambda _root: lambda **_kwargs: report
    )

    bundle = pypi_adapter.build_pypi_signal_bundle(
        artifact_path=tmp_path / "fixture.tar.gz",
        artifact_id=uuid4(),
        package_name="fixture",
        package_version="1.0.0",
        runtime_root=tmp_path,
        work_root=tmp_path / "data",
    )

    assert bundle.outcome is StageOutcome.FAILED
    assert "install stage failed" in (bundle.error or "")
    assert bundle.signals[-1].payload["execution_status"] == "failed"


@pytest.mark.parametrize(
    "status,expected",
    [
        # Every stage completed in this fixture, so incomplete packet capture is
        # an observation gap, not a failed run: PARTIAL, never SUCCEEDED.
        ("success (2 frames, 2 parsed IP packets, 1 flows)", StageOutcome.SUCCEEDED),
        ("partial (2 link-layer frames, 0 parsed IP packets)", StageOutcome.PARTIAL),
        ("partial (pcap header only; 0 captured frames)", StageOutcome.PARTIAL),
        ("failed to decode pcap", StageOutcome.PARTIAL),
        ("missing", StageOutcome.PARTIAL),
    ],
)
def test_pypi_telemetry_survives_llm_and_reporter(tmp_path, monkeypatch, status, expected) -> None:
    from hyena_contracts import HumanReviewStatus, VerdictLabel
    from hyena_llm import apply_verified_adjudication, decide_raw
    from hyena_llm.semantic import model_input
    from hyena_reporter import build_report

    from tests.llm.test_local import make_input

    value, _ = make_input()
    packet_observation = {
        "status": "complete" if expected is StageOutcome.SUCCEEDED else "partial",
        "captured_frames": 3,
        "parsed_ip_packets": 2,
        "arp_frames": 1,
        "unparsed_frames": 0,
        "kernel_dropped": 0,
    }
    report = SimpleNamespace(
        schema_version="2.0",
        analysis={"status": "completed", "duration_seconds": 0.25},
        errors=[],
        summary={"severity": "INFO", "network_events": 2, "packet_observation": packet_observation},
        collector_status={"pcap": status, "gvisor": "active", "sinkhole": "active"},
        stages=[
            SimpleNamespace(name=name, status="completed", exit_code=0, duration_seconds=0.1)
            for name in ("install", "import")
        ],
    )
    monkeypatch.setattr(pypi_adapter, "_import_analyze_package", lambda _: lambda **kw: report)
    bundle = pypi_adapter.build_pypi_signal_bundle(
        artifact_path=tmp_path / "synthetic.tar.gz",
        artifact_id=value.artifact.artifact_id,
        package_name="synthetic",
        package_version="1",
        runtime_root=tmp_path,
        work_root=tmp_path / "data",
    )
    assert bundle.outcome is expected
    assert bundle.signals[-1].payload["execution_status"] == "completed"
    assert bundle.signals[-1].payload["collector_status"]["pcap"] == status
    assert bundle.signals[-1].payload["duration_seconds"] == 0.25
    value.dast_signals = bundle
    payload = model_input(value)
    assert isinstance(payload["dast_signals"], dict)
    assert payload["dast_signals"]["outcome"] == expected.value
    assert payload["dast_signals"]["error"] == bundle.error
    assert (
        next(
            s for s in payload["dast_signals"]["signals"] if s.get("signal_type") == "dast-summary"
        )["payload"]["packet_observation"]
        == packet_observation
    )
    raw = decide_raw(value)
    final = apply_verified_adjudication(value, raw)
    final.label = VerdictLabel.BENIGN  # Even a benign model result cannot hide failed observation.
    result = build_report(value, raw, final)
    assert result.dast_signals == bundle
    if expected is not StageOutcome.SUCCEEDED:
        assert result.errors["dast"] == bundle.error
        assert any("zero parsed packets" in item for item in result.limitations)
        assert result.human_review_status is HumanReviewStatus.PENDING


def test_build_pypi_signal_bundle_uses_injected_analyzer_instead_of_local_import(
    tmp_path, monkeypatch
) -> None:
    """A caller that can't run analyze_package on this host (e.g. an orchestrator on
    Windows shelling the run out to a Linux VM) must be able to hand in its own
    analyzer callable instead of relying on `_import_analyze_package`'s local import."""

    def _fail_if_called(_root: object) -> None:
        raise AssertionError("must not fall back to the local analyze_package import")

    monkeypatch.setattr(pypi_adapter, "_import_analyze_package", _fail_if_called)

    received: dict[str, object] = {}

    def fake_analyzer(**kwargs: object) -> SimpleNamespace:
        received.update(kwargs)
        return SimpleNamespace(
            schema_version="2.0",
            analysis={"status": "completed"},
            errors=[],
            stages=[
                SimpleNamespace(name="install", status="completed", exit_code=0, stderr=""),
                SimpleNamespace(name="import", status="completed", exit_code=0, stderr=""),
            ],
            summary={"severity": "INFO"},
            collector_status={"pcap": "success (1 frame)"},
        )

    bundle = pypi_adapter.build_pypi_signal_bundle(
        artifact_path=tmp_path / "fixture.tar.gz",
        artifact_id=uuid4(),
        package_name="fixture",
        package_version="1.0.0",
        runtime_root=tmp_path,
        work_root=tmp_path / "data",
        analyzer=fake_analyzer,
    )

    assert bundle.outcome is StageOutcome.SUCCEEDED
    assert received["package"] == "fixture"
    assert received["version"] == "1.0.0"
    assert received["offline"] is True


def test_failed_install_with_findings_is_partial_not_discarded(tmp_path, monkeypatch) -> None:
    """A setup.py that exfiltrates and then dies before pip writes metadata still ran."""

    report = SimpleNamespace(
        schema_version="2.0",
        analysis={"status": "completed", "duration_seconds": 1.0},
        errors=[],
        stages=[
            SimpleNamespace(
                name="install",
                status="failed",
                exit_code=1,
                stderr="Exactly one .dist-info should have been produced, but found 0",
            )
        ],
        signals={
            "events": [
                {
                    "category": "file",
                    "type": "file.read",
                    "stage": "install",
                    "source": "gvisor",
                    "data": {"path": "/root/.netrc"},
                }
            ]
        },
        summary={},
        collector_status={"pcap": "success (2 frames, 2 parsed IP packets, 1 flows)"},
    )
    monkeypatch.setattr(
        pypi_adapter, "_import_analyze_package", lambda _root: lambda **_kwargs: report
    )

    bundle = pypi_adapter.build_pypi_signal_bundle(
        artifact_path=tmp_path / "fixture.tar.gz",
        artifact_id=uuid4(),
        package_name="fixture",
        package_version="1.0.0",
        runtime_root=tmp_path,
        work_root=tmp_path / "data",
    )

    assert bundle.outcome is StageOutcome.PARTIAL
    assert "install stage failed" in (bundle.error or "")
    assert _without_routing(bundle.signals)[0].signal_type == "file.sensitive_read"


def test_completed_install_fallback_keeps_the_run_usable(tmp_path, monkeypatch) -> None:
    """pip refusing the package is not the same as its install code never running."""

    report = SimpleNamespace(
        schema_version="2.0",
        analysis={"status": "completed", "duration_seconds": 1.0},
        errors=[],
        stages=[
            SimpleNamespace(
                name="install", status="failed", exit_code=1, stderr="metadata-generation-failed"
            ),
            SimpleNamespace(name="install_fallback", status="completed", exit_code=0, stderr=""),
        ],
        summary={"severity": "INFO"},
        collector_status={"pcap": "success (2 frames, 2 parsed IP packets, 1 flows)"},
    )
    monkeypatch.setattr(
        pypi_adapter, "_import_analyze_package", lambda _root: lambda **_kwargs: report
    )

    bundle = pypi_adapter.build_pypi_signal_bundle(
        artifact_path=tmp_path / "fixture.tar.gz",
        artifact_id=uuid4(),
        package_name="fixture",
        package_version="1.0.0",
        runtime_root=tmp_path,
        work_root=tmp_path / "data",
    )

    assert bundle.outcome is StageOutcome.PARTIAL
    assert "install stage failed" in (bundle.error or "")


@pytest.mark.parametrize("stage_name", ["build", "install", "import", "probe:synthetic"])
def test_nonzero_pypi_stage_cannot_look_completed(stage_name) -> None:
    report = SimpleNamespace(
        stages=[
            SimpleNamespace(
                name=name, status="completed", exit_code=1 if name == stage_name else 0, stderr=""
            )
            for name in ("build", "install", "import", "probe:synthetic")
        ]
    )
    assert pypi_adapter._required_stage_error(report)


def test_map_raw_event_to_envelope_maps_severity_from_type() -> None:
    """Upstream parity: raw behavior events become signals of their own, the way
    npm_adapter has always mapped them. Findings are a rollup on top of these, not a
    replacement, so an event no rule matched still reaches the model.
    """

    event = {
        "timestamp": "t",
        "source": "gvisor",
        "category": "file",
        "type": "file.read",
        "stage": "install",
        "data": {"path": "/root/.ssh/id_rsa"},
    }

    envelope = pypi_adapter.map_raw_event_to_envelope(
        event,
        artifact_id=uuid4(),
        run_id=uuid4(),
        producer=ProducerInfo(name="hyena-dast-pypi", version="0.2.0"),
    )

    assert envelope.severity is SignalSeverity.HIGH
    assert envelope.signal_type == "dast.pypi.file.file.read"
    assert envelope.confidence == 1.0
    assert envelope.evidence[0].location == "install:gvisor"


def test_fs_diff_events_synthesizes_typed_events_per_kind() -> None:
    # fs-diff entries are snapshot comparisons, not gvisor trace points, so nothing
    # else would surface file creation as a raw event.
    events = pypi_adapter._fs_diff_events(
        {"created": [{"path": "/workspace/dropped.sh"}], "modified": [], "deleted": []}
    )

    assert len(events) == 1
    assert events[0]["type"] == "filesystem.created"
    assert events[0]["data"]["path"] == "/workspace/dropped.sh"


def test_raw_behavior_events_reach_the_bundle_and_flow_entries_are_dropped(
    tmp_path, monkeypatch
) -> None:
    def fake_analyzer(**_kwargs: object) -> SimpleNamespace:
        return SimpleNamespace(
            schema_version="2.0",
            analysis={"status": "completed"},
            errors=[],
            stages=[
                SimpleNamespace(name="install", status="completed", exit_code=0, stderr=""),
                SimpleNamespace(name="import", status="completed", exit_code=0, stderr=""),
            ],
            summary={"severity": "INFO"},
            collector_status={"pcap": "success (1 frame)"},
            behavior={
                "processes": [
                    {
                        "timestamp": "t",
                        "source": "gvisor",
                        "category": "process",
                        "type": "process.exec",
                        "stage": "install",
                        "data": {},
                    }
                ],
                "files": [],
                "connections": [],
                "privilege": [],
                "dns": [
                    {
                        "timestamp": "t",
                        "source": "gvisor",
                        "category": "dns",
                        "type": "dns.query",
                        "stage": "install",
                        "data": {},
                    },
                    # pcap flow summary: no "type", a different shape entirely, must be dropped
                    {"source": "pcap", "dst": "1.2.3.4", "dst_port": 53},
                ],
            },
            filesystem_diff={
                "created": [{"path": "/workspace/dropped.sh"}],
                "modified": [],
                "deleted": [],
            },
        )

    monkeypatch.setattr(pypi_adapter, "_import_analyze_package", lambda _root: lambda **_k: None)

    bundle = pypi_adapter.build_pypi_signal_bundle(
        artifact_path=tmp_path / "fixture.tar.gz",
        artifact_id=uuid4(),
        package_name="fixture",
        package_version="1.0.0",
        runtime_root=tmp_path,
        work_root=tmp_path / "data",
        analyzer=fake_analyzer,
    )

    types = {signal.signal_type for signal in bundle.signals}
    assert types >= {
        "dast.pypi.process.process.exec",
        "dast.pypi.dns.dns.query",
        "dast.pypi.filesystem.filesystem.created",
    }
    # three raw events plus the summary rollup; the flow-shaped dns entry is not a signal
    assert len(_without_routing(bundle.signals)) == 4


def test_a_report_without_behavior_still_builds(tmp_path, monkeypatch) -> None:
    # The VM path reconstructs AnalysisReport from JSON and older runs have no
    # `behavior` attribute at all; the adapter must not require it.
    def fake_analyzer(**_kwargs: object) -> SimpleNamespace:
        return SimpleNamespace(
            schema_version="2.0",
            analysis={"status": "completed"},
            errors=[],
            stages=[
                SimpleNamespace(name="install", status="completed", exit_code=0, stderr=""),
                SimpleNamespace(name="import", status="completed", exit_code=0, stderr=""),
            ],
            summary={"severity": "INFO"},
            collector_status={"pcap": "success (1 frame)"},
        )

    monkeypatch.setattr(pypi_adapter, "_import_analyze_package", lambda _root: lambda **_k: None)

    bundle = pypi_adapter.build_pypi_signal_bundle(
        artifact_path=tmp_path / "fixture.tar.gz",
        artifact_id=uuid4(),
        package_name="fixture",
        package_version="1.0.0",
        runtime_root=tmp_path,
        work_root=tmp_path / "data",
        analyzer=fake_analyzer,
    )

    assert bundle.outcome is StageOutcome.SUCCEEDED
    assert len(_without_routing(bundle.signals)) == 1


# ---------------------------------------------------------------------------
# Execution coverage, from the upstream DAST work. Brought over as whole
# tests rather than merged into the ones above: these assert on the new
# execution report and the fail-closed gates, the ones above assert on this
# repository's own evidence-preserving outcome rules, and both have to hold.
#
# Each bundle call is given a work_root under tmp_path. This repository refuses
# to run DAST without an explicit one, so that artifacts and traces stay inside
# data/ -- upstream has no such requirement and its tests pass none.
# ---------------------------------------------------------------------------

PRODUCER = ProducerInfo(name="hyena-dast-pypi", version="test")


def _stage(name: str, status: str, exit_code: int = 0, stderr: str = ""):
    # stderr and duration_seconds are read by this repository's adapter when it
    # builds the failure list, so the stub has to carry them.
    return SimpleNamespace(
        name=name,
        status=status,
        exit_code=exit_code,
        started_at=None,
        finished_at=None,
        stderr=stderr,
        duration_seconds=0.0,
    )


def _finding(**overrides) -> pypi_adapter.LegacyFinding:
    default = pypi_adapter.LegacyFinding(
        rule_id="network.metadata_or_blocked",
        title="Cloud metadata or restricted network access attempted",
        confidence=0.92,
        stage="install",
        evidence=[
            {
                "timestamp": "t",
                "source": "gvisor",
                "category": "network",
                "type": "connect",
                "stage": "install",
                "pid": 1,
                "ppid": None,
                "data": {"address": "169.254.169.254"},
            }
        ],
        repeat_count=1,
    )
    return dataclasses.replace(default, **overrides)


def test_sinkholed_requests_keep_their_pypi_signal_type(artifact_id):
    """The verdict policy finds PyPI network activity by the `dast.pypi.network.` prefix."""

    event = {
        "timestamp": "t",
        "source": "sinkhole",
        "category": "network",
        "type": "network.sinkholed_request",
        "stage": "install",
        "data": {"sni": "collector.example", "method": "POST", "path": "/collect"},
    }
    envelope = pypi_adapter.map_raw_event_to_envelope(
        event, artifact_id=artifact_id, run_id=uuid4(), producer=PRODUCER
    )
    assert envelope.signal_type == "dast.pypi.network.network.sinkholed_request"
    assert envelope.severity is SignalSeverity.INFO


def test_findings_the_verdict_policy_reads_stay_in_the_bundle_vocabulary(artifact_id):
    for rule_id in ("file.sensitive_read", "process.shell_or_downloader"):
        envelope = pypi_adapter.map_finding_to_envelope(
            _finding(rule_id=rule_id), artifact_id=artifact_id, run_id=uuid4(), producer=PRODUCER
        )
        assert envelope.signal_type == rule_id
        assert envelope.payload["severity_policy"]["mapped"] is True


def test_map_finding_to_envelope_maps_severity_and_evidence(artifact_id, tmp_path):
    run_id = uuid4()
    envelope = pypi_adapter.map_finding_to_envelope(
        _finding(), artifact_id=artifact_id, run_id=run_id, producer=PRODUCER
    )
    assert envelope.severity is SignalSeverity.HIGH
    assert envelope.signal_type == "network.metadata_or_blocked"
    assert envelope.confidence == 0.92
    assert envelope.evidence[0].kind == "network"
    assert envelope.evidence[0].location == "install:gvisor"


def test_map_summary_to_envelope_falls_back_to_info_on_unknown_severity(artifact_id, tmp_path):
    run_id = uuid4()
    envelope = pypi_adapter.map_summary_to_envelope(
        {"risk_score": 0, "severity": "not-a-real-severity"},
        artifact_id=artifact_id,
        run_id=run_id,
        producer=PRODUCER,
    )
    assert envelope.severity is SignalSeverity.INFO
    assert envelope.payload["severity_policy"]["severity"] == "info"
    assert envelope.payload["severity_policy"]["scored"] is False
    assert "risk_score" not in envelope.payload


def test_pypi_and_npm_equivalent_summary_behaviors_have_identical_grades(artifact_id):
    equivalents = (
        ("env_full_enumerations", "env_bulk_iterations", SignalSeverity.LOW),
        ("outside_package_dir", "outside_package_dir_writes", SignalSeverity.MEDIUM),
        ("sensitive_path_hits", "sensitive_path_access", SignalSeverity.HIGH),
        ("base64_decode_then_exec", "base64_decode_then_exec", SignalSeverity.HIGH),
        ("autostart_writes", "autostart_writes", SignalSeverity.HIGH),
    )
    for npm_key, pypi_key, expected in equivalents:
        npm_summary = npm_adapter.map_summary_to_envelope(
            {"counts": {npm_key: 7}},
            artifact_id=artifact_id,
            run_id=uuid4(),
            producer=ProducerInfo(name="hyena-dast-npm", version="test"),
        )
        pypi_summary = pypi_adapter.map_summary_to_envelope(
            {"counts": {pypi_key: 7}},
            artifact_id=artifact_id,
            run_id=uuid4(),
            producer=PRODUCER,
        )
        assert npm_summary.severity is pypi_summary.severity is expected


def test_pypi_sinkhole_payload_pattern_is_medium_review_not_high(artifact_id):
    event = {
        "timestamp": "2026-01-01T00:00:00Z",
        "source": "sinkhole",
        "category": "network",
        "type": "network.sinkholed_request",
        "stage": "install",
        "data": {
            "sni": "collector.example",
            "method": "POST",
            "path": "/collect",
            "exfil_pattern_hits": ["aws_credentials"],
        },
    }
    envelope = pypi_adapter.map_raw_event_to_envelope(
        event, artifact_id=artifact_id, run_id=uuid4(), producer=PRODUCER
    )
    assert envelope.severity is SignalSeverity.MEDIUM
    assert envelope.payload["severity_policy"]["review_required"] is True


def test_build_pypi_signal_bundle_success(monkeypatch, artifact_id, tmp_path):
    report = SimpleNamespace(
        schema_version="2.0",
        analysis={
            "status": "completed",
            "distribution_type": "wheel",
            "import_candidates": ["left_pad"],
            "import_module": "left_pad",
            "install_succeeded": True,
            "dist_info_present": True,
        },
        errors=[],
        summary={},
        sandbox={"network_mode": "sinkhole", "resource_limits_verified": True},
        # network_sinkholed reflects an actually-observed capture (mirrors npm_adapter's
        # counts.get("sinkholed_requests", 0) > 0), not merely that network_mode was
        # configured as "sinkhole" -- see signals.py's build_network_signals.
        signals={
            "summary": {"counts": {"sinkholed_requests": 1}},
            "events": [
                {
                    "timestamp": "t",
                    "source": "gvisor",
                    "category": "network",
                    "type": "network.connect",
                    "stage": "install",
                    "data": {"dst_ip": "169.254.169.254", "dst_port": 80},
                }
            ],
        },
        collector_status={"pcap": "success (1 frame)"},
        stages=[_stage("install", "completed"), _stage("import:left_pad", "completed")],
        behavior={
            "processes": [
                {
                    "timestamp": "t",
                    "source": "gvisor",
                    "category": "process",
                    "type": "process.exec",
                    "stage": "install",
                    "data": {},
                }
            ],
            "files": [],
            "connections": [],
            "privilege": [],
            "dns": [
                {
                    "timestamp": "t",
                    "source": "gvisor",
                    "category": "dns",
                    "type": "dns.query",
                    "stage": "install",
                    "data": {},
                },
                # flow-shaped, no "type" -- must be dropped
                {"source": "pcap", "dst": "1.2.3.4", "dst_port": 53},
            ],
        },
        filesystem_diff={
            "created": [{"path": "/workspace/dropped.sh"}],
            "modified": [],
            "deleted": [],
        },
    )
    monkeypatch.setattr(
        pypi_adapter, "_import_analyze_package", lambda _root: lambda **kwargs: report
    )

    bundle = pypi_adapter.build_pypi_signal_bundle(
        work_root=tmp_path / "data",
        artifact_path=tmp_path / "pkg.whl",
        artifact_id=artifact_id,
        package_name="left-pad",
        package_version="1.3.0",
    )
    assert bundle.outcome is StageOutcome.SUCCEEDED, bundle.error
    # process.exec + dns.query + filesystem.created (raw events) + 1 finding + 1 summary rollup
    assert len(_without_routing(bundle.signals)) == 5
    assert {s.signal_type for s in bundle.signals} >= {
        "dast.pypi.process.process.exec",
        "dast.pypi.dns.dns.query",
        "dast.pypi.filesystem.filesystem.created",
        "dast-summary",
        "dast.pypi.runtime-routing",
    }
    assert bundle.execution is not None
    assert bundle.execution.entry_point_kind is EntryPointKind.IMPORT_CANDIDATE
    assert bundle.execution.entry_point_path == "left_pad"
    assert bundle.execution.install_succeeded is True
    assert bundle.execution.network_sinkholed is True
    assert bundle.execution.distribution_kind == "wheel"
    assert len(bundle.execution.dependency_requests) == 0  # report fixture has no `.package`


def test_pypi_dependency_request_reads_report_package(tmp_path):
    report = SimpleNamespace(package={"ecosystem": "pypi", "name": "left-pad", "version": "1.3.0"})
    dep = pypi_adapter._pypi_dependency_request(report, {"install_succeeded": True})
    assert dep is not None
    assert dep.name == "left-pad"
    assert dep.version == "1.3.0"
    assert dep.registry == "pypi"
    assert dep.resolved is True


def test_build_pypi_signal_bundle_reports_partial_when_install_ok_but_import_fails(
    monkeypatch, artifact_id, tmp_path
):
    """install succeeding but every import candidate failing (a real, common case: a
    distribution/import-name mismatch the disk-scan strategy still can't resolve, or a
    package with a genuinely broken __init__.py) must not collapse to the same generic
    FAILED as a total harness crash -- there's still real evidence (the install stage
    itself, any events during it)."""
    report = SimpleNamespace(
        schema_version="2.0",
        analysis={
            "status": "completed",
            "distribution_type": "sdist",
            "import_candidates": ["weird_pkg", "weird_pkg_dist"],
            "import_module": None,
            "install_succeeded": True,
            "dist_info_present": True,
        },
        errors=[],
        summary={},
        sandbox={"network_mode": "restricted"},
        collector_status={"pcap": "success (1 frame)"},
        stages=[
            _stage("install", "completed"),
            _stage("import:weird_pkg", "failed", 1),
            _stage("import:weird_pkg_dist", "failed", 1),
        ],
        behavior={"processes": [], "files": [], "connections": [], "privilege": [], "dns": []},
        filesystem_diff={"created": [], "modified": [], "deleted": []},
    )
    monkeypatch.setattr(
        pypi_adapter, "_import_analyze_package", lambda _root: lambda **kwargs: report
    )

    bundle = pypi_adapter.build_pypi_signal_bundle(
        work_root=tmp_path / "data",
        artifact_path=tmp_path / "pkg.tar.gz",
        artifact_id=artifact_id,
        package_name="weird-pkg",
        package_version="1.0.0",
    )
    assert bundle.outcome is StageOutcome.PARTIAL
    assert bundle.reason_code is FailureReasonCode.IMPORT_NAME_UNRESOLVED
    assert bundle.execution is not None
    assert bundle.execution.install_succeeded is True
    assert bundle.execution.import_or_require_succeeded is False
    assert bundle.execution.network_blocked is True


def test_build_pypi_signal_bundle_records_observability_degradation(
    monkeypatch, artifact_id, tmp_path
):
    """gVisor remote stream not active (e.g. the -trace runtime isn't configured) is a real
    reduction in what got watched -- ExecutionReport must say so, even though PyPI's redundant
    collector set (pcap/fs-diff/sinkhole) means this doesn't need to fail the whole run closed the
    way npm's single-point-of-failure sandbox does."""
    report = SimpleNamespace(
        schema_version="2.0",
        analysis={
            "status": "completed",
            "distribution_type": "wheel",
            "import_candidates": ["left_pad"],
            "import_module": "left_pad",
            "install_succeeded": True,
            "dist_info_present": True,
        },
        errors=[],
        summary={},
        sandbox={"network_mode": "restricted"},
        collector_status={"gvisor": "isolation only: runsc-trace runtime missing"},
        stages=[_stage("install", "completed"), _stage("import:left_pad", "completed")],
        behavior={"processes": [], "files": [], "connections": [], "privilege": [], "dns": []},
        filesystem_diff={"created": [], "modified": [], "deleted": []},
    )
    monkeypatch.setattr(
        pypi_adapter, "_import_analyze_package", lambda _root: lambda **kwargs: report
    )

    bundle = pypi_adapter.build_pypi_signal_bundle(
        work_root=tmp_path / "data",
        artifact_path=tmp_path / "pkg.whl",
        artifact_id=artifact_id,
        package_name="left-pad",
        package_version="1.3.0",
    )
    # Upstream calls this SUCCEEDED: one collector degraded, the others still
    # watching, so the run is not fail-closed. This repository stops one step
    # short of SUCCEEDED whenever packet capture is not complete -- what the
    # capture missed is unknown, and "unknown" must not be reported as a clean
    # run. It is not fail-closed either: PARTIAL keeps every observation, and the
    # degradation travels in the error text below.
    assert bundle.outcome is StageOutcome.PARTIAL
    assert bundle.error is not None
    assert "pypi_telemetry_incomplete" in bundle.error
    assert bundle.reason_code is FailureReasonCode.OBSERVABILITY_FAILED
    assert bundle.execution is not None
    assert bundle.execution.observability_ok is False


def test_pypi_remote_collector_status_is_observable():
    report = SimpleNamespace(collector_status={"gvisor": "remote collector active"})
    assert pypi_adapter._pypi_observability_ok(report) is True


def test_build_pypi_signal_bundle_classifies_missing_dist_info(monkeypatch, artifact_id, tmp_path):
    report = SimpleNamespace(
        schema_version="2.0",
        analysis={
            "status": "completed",
            "distribution_type": "sdist",
            "import_candidates": ["broken_pkg"],
            "import_module": None,
            "install_succeeded": False,
            "dist_info_present": False,
        },
        errors=[],
        summary={},
        sandbox={"network_mode": "restricted"},
        collector_status={"pcap": "success (1 frame)"},
        stages=[_stage("install", "failed", 1)],
        behavior={"processes": [], "files": [], "connections": [], "privilege": [], "dns": []},
        filesystem_diff={"created": [], "modified": [], "deleted": []},
    )
    monkeypatch.setattr(
        pypi_adapter, "_import_analyze_package", lambda _root: lambda **kwargs: report
    )

    bundle = pypi_adapter.build_pypi_signal_bundle(
        work_root=tmp_path / "data",
        artifact_path=tmp_path / "pkg.tar.gz",
        artifact_id=artifact_id,
        package_name="broken-pkg",
        package_version="1.0.0",
    )
    assert bundle.execution is not None
    install_stage = next(s for s in bundle.execution.stages if s.name == "install")
    assert install_stage.reason_code is FailureReasonCode.PACKAGE_METADATA_INVALID


def test_dependency_install_stage_has_dependency_specific_reason_code():
    assert (
        pypi_adapter._classify_pypi_stage_reason("dependency_install", "failed", True)
        is FailureReasonCode.DEPENDENCY_UNAVAILABLE
    )
    assert (
        pypi_adapter._classify_pypi_stage_reason("dependency_install", "timeout", True)
        is FailureReasonCode.INSTALL_TIMEOUT
    )


def test_build_pypi_signal_bundle_reports_failure(monkeypatch, artifact_id, tmp_path):
    # No stages and nothing observed: this repository's adapter walks the stage
    # list even when the analysis failed, because a failed analysis usually still
    # observed something. Here there is genuinely nothing.
    report = SimpleNamespace(
        schema_version="2.0",
        analysis={"status": "failed"},
        errors=["sandbox unavailable"],
        summary={},
        stages=[],
        behavior={},
        collector_status={},
        filesystem_diff={},
        sandbox={},
    )
    monkeypatch.setattr(
        pypi_adapter, "_import_analyze_package", lambda _root: lambda **kwargs: report
    )

    bundle = pypi_adapter.build_pypi_signal_bundle(
        work_root=tmp_path / "data",
        artifact_path=tmp_path / "pkg.whl",
        artifact_id=artifact_id,
        package_name="left-pad",
        package_version="1.3.0",
    )
    assert bundle.outcome is StageOutcome.FAILED
    assert bundle.error is not None
    assert "sandbox unavailable" in bundle.error


def test_build_pypi_signal_bundle_catches_analyzer_exceptions(monkeypatch, artifact_id, tmp_path):
    def boom(**kwargs):
        raise RuntimeError("docker daemon unreachable")

    monkeypatch.setattr(pypi_adapter, "_import_analyze_package", lambda _root: boom)

    bundle = pypi_adapter.build_pypi_signal_bundle(
        work_root=tmp_path / "data",
        artifact_path=tmp_path / "pkg.whl",
        artifact_id=artifact_id,
        package_name="left-pad",
        package_version="1.3.0",
    )
    assert bundle.outcome is StageOutcome.FAILED
    assert bundle.error is not None
    assert "docker daemon unreachable" in bundle.error


def test_windows_only_artifact_is_routed_to_kvm_analyzer(monkeypatch, artifact_id, tmp_path):
    monkeypatch.setenv("PYPI_WINDOWS_RUNTIME_ENABLED", "true")
    artifact = tmp_path / "sample-1.0-cp312-cp312-win_amd64.whl"
    artifact.write_bytes(b"not needed by the mocked analyzer")
    called = []
    monkeypatch.setattr(
        pypi_adapter,
        "_platform_verdict",
        lambda path, **_kw: SimpleNamespace(
            target="windows", tier="T3", reason="Windows wheel tag", evidence=[]
        ),
    )

    def fake_windows(**kwargs):
        called.append(kwargs)
        return SimpleNamespace(
            schema_version="2.0",
            analysis={"status": "failed"},
            errors=["windows analyzer selected"],
            stages=[],
            sandbox={"runtime": "kvm+sysmon", "observability_ok": False},
            collector_status={},
            signals={},
            package={},
        )

    monkeypatch.setattr(pypi_adapter, "_analyze_windows_package", fake_windows)
    monkeypatch.setattr(
        pypi_adapter,
        "_import_analyze_package",
        lambda *_a: pytest.fail("Linux analyzer must not be selected"),
    )
    bundle = pypi_adapter.build_pypi_signal_bundle(
        work_root=tmp_path / "data",
        artifact_path=artifact,
        artifact_id=artifact_id,
        package_name="sample",
        package_version="1.0",
    )
    assert called and called[0]["artifact_path"] == artifact
    assert bundle.outcome is StageOutcome.FAILED
    assert "windows analyzer selected" in (bundle.error or "")
    routing = next(s for s in bundle.signals if s.signal_type == "dast.pypi.runtime-routing")
    assert routing.payload["target"] == "windows"
    assert routing.payload["attempted_platforms"] == ["windows"]
    assert routing.payload["executed_platforms"] == ["windows"]


def test_windows_only_artifact_uses_injected_remote_analyzer(monkeypatch, artifact_id, tmp_path):
    monkeypatch.setenv("PYPI_WINDOWS_RUNTIME_ENABLED", "true")
    artifact = tmp_path / "sample-1.0-cp312-cp312-win_amd64.whl"
    artifact.write_bytes(b"synthetic placeholder")
    monkeypatch.setattr(
        pypi_adapter,
        "_platform_verdict",
        lambda path, **_kw: SimpleNamespace(
            target="windows", tier="T3", reason="Windows wheel tag", evidence=[]
        ),
    )
    monkeypatch.setattr(
        pypi_adapter,
        "_analyze_windows_package",
        lambda **kwargs: pytest.fail(
            "local libvirt must not be used when a remote analyzer exists"
        ),
    )
    received = {}

    def remote_windows(**kwargs):
        received.update(kwargs)
        return _successful_platform_report("windows", "process.exec")

    bundle = pypi_adapter.build_pypi_signal_bundle(
        work_root=tmp_path / "data",
        artifact_path=artifact,
        artifact_id=artifact_id,
        package_name="sample",
        package_version="1.0",
        timeout=321,
        windows_analyzer=remote_windows,
    )

    assert bundle.outcome is StageOutcome.SUCCEEDED
    assert received["artifact_path"] == artifact
    assert received["artifact_id"] == artifact_id
    assert received["timeout"] == 321


def test_windows_only_artifact_is_skipped_when_runtime_is_not_enabled(
    monkeypatch, artifact_id, tmp_path
):
    monkeypatch.delenv("PYPI_WINDOWS_RUNTIME_ENABLED", raising=False)
    artifact = tmp_path / "sample-1.0-cp312-cp312-win_amd64.whl"
    artifact.write_bytes(b"not needed because the runtime is disabled")
    monkeypatch.setattr(
        pypi_adapter,
        "_platform_verdict",
        lambda path, **_kw: SimpleNamespace(
            target="windows", tier="T3", reason="Windows wheel tag", evidence=[]
        ),
    )
    monkeypatch.setattr(
        pypi_adapter,
        "_analyze_windows_package",
        lambda **kwargs: pytest.fail("disabled Windows runtime must not be called"),
    )
    monkeypatch.setattr(
        pypi_adapter,
        "_import_analyze_package",
        lambda *_a: pytest.fail("Windows-only artifacts must not fall back to Linux"),
    )

    bundle = pypi_adapter.build_pypi_signal_bundle(
        work_root=tmp_path / "data",
        artifact_path=artifact,
        artifact_id=artifact_id,
        package_name="sample",
        package_version="1.0",
    )

    assert bundle.outcome is StageOutcome.UNSUPPORTED
    assert bundle.error == "Windows runtime disabled by PYPI_WINDOWS_RUNTIME_ENABLED"
    routing = next(s for s in bundle.signals if s.signal_type == "dast.pypi.runtime-routing")
    assert routing.payload["attempted_platforms"] == []
    assert routing.payload["executed_platforms"] == []
    assert routing.payload["skipped_platforms"] == {"windows": "feature_disabled"}


def test_manifest_filename_routes_a_content_addressed_windows_wheel(tmp_path):
    artifact = tmp_path / ("a" * 64)
    artifact.write_bytes(b"the tag is decisive; archive parsing must not run")

    route = pypi_adapter._platform_verdict(
        artifact,
        artifact_name="sample-1.0-cp312-cp312-win_amd64.whl",
    )

    assert route.target == "windows"
    assert route.evidence[0].marker == "win_amd64"


def test_pypi_bundle_reports_unverified_resource_limits(monkeypatch, artifact_id, tmp_path):
    """A run that aborted because check_runtime() couldn't confirm --pids-limit is actually
    enforced must not report resource_limits_verified=True -- the contract's default is
    "unknown-but-assumed-fine", which is exactly the wrong answer for the one run that knows
    it isn't fine (see package.py's sandbox={"resource_limits_verified": sandbox_ready})."""
    report = SimpleNamespace(
        schema_version="2.0",
        analysis={"status": "failed"},
        errors=[
            "sandbox unavailable: resource-limit enforcement could not be verified "
            "under runtime=runsc-trace"
        ],
        summary={},
        sandbox={"network_mode": "restricted", "resource_limits_verified": False},
        collector_status={"filesystem": "success"},
        stages=[],
        behavior={},
        filesystem_diff={"created": [], "modified": [], "deleted": []},
    )
    monkeypatch.setattr(
        pypi_adapter, "_import_analyze_package", lambda _root: lambda **kwargs: report
    )

    # The monorepo blocks calls that do not state a work root (to keep output from leaking
    # outside `data/`).
    bundle = pypi_adapter.build_pypi_signal_bundle(
        artifact_path=tmp_path / "pkg.whl",
        artifact_id=artifact_id,
        package_name="left-pad",
        package_version="1.3.0",
        runtime_root=tmp_path,
        work_root=tmp_path / "data",
    )
    assert bundle.reason_code is FailureReasonCode.SANDBOX_START_FAILED
    assert bundle.execution is not None
    assert bundle.execution.resource_limits_verified is False


def test_a_process_excerpt_keeps_the_whole_command_ahead_of_the_environment() -> None:
    """The build-shell rule reads argv; the raw syscall args used to push it past the cut."""

    import json

    command = "cd /tmp/pip-req-build-x/build && /usr/bin/cmake -E cmake_depends " + "a/" * 150
    data = {
        "args": "0x7eac /bin/sh, [" + "ENV=" + "x" * 3000 + "]",
        "cwd": "/tmp/pip-req-build-x/build",
        "argv": ["/bin/sh", "-c", command],
        "exe": "/bin/sh",
        "comm": "gmake",
    }

    excerpt = pypi_adapter._data_excerpt(data)

    assert list(json.loads(excerpt[: excerpt.index(', "args"')] + "}")) == [
        "comm",
        "exe",
        "argv",
        "cwd",
    ]
    assert command in excerpt


def test_other_event_excerpts_keep_their_short_cap() -> None:
    assert len(pypi_adapter._data_excerpt({"path": "/tmp/" + "a" * 900})) == 500


def test_a_successful_python_retry_is_the_install_that_counts() -> None:
    """The runtime retries a Python-compatibility failure on another interpreter; the
    first attempt's failed build and install must not fail a run whose retry worked."""
    report = SimpleNamespace(
        stages=[
            _stage("build", "failed", 1, stderr="requires a different Python"),
            _stage("install", "failed", 1),
            _stage("py311:build", "completed"),
            _stage("py311:install", "completed"),
            _stage("import:pkg", "completed"),
        ]
    )
    assert pypi_adapter._required_stage_error(report) is None

    report.stages[3] = _stage("py311:install", "timeout", 124)
    assert "install stage timeout" in (pypi_adapter._required_stage_error(report) or "")
    assert (
        pypi_adapter._classify_pypi_stage_reason("py311:install", "timeout", None)
        is FailureReasonCode.INSTALL_TIMEOUT
    )


def _successful_platform_report(platform: str, event_type: str):
    runtime = "kvm+sysmon" if platform == "windows" else "runsc-pypi-trace"
    sandbox = {
        "runtime": runtime,
        "network_mode": "sinkhole",
        "resource_limits_verified": True,
    }
    collector_status = {
        "gvisor": "remote collector active",
        "pcap": "success (1 frames, 1 parsed IP packets, 1 flows)",
    }
    if platform == "windows":
        sandbox["observability_ok"] = True
        collector_status = {"sysmon": "success"}
    event = {
        "timestamp": "2026-01-01T00:00:00+00:00",
        "source": "sysmon" if platform == "windows" else "gvisor",
        "category": "process",
        "type": event_type,
        "stage": "import:pkg",
        "data": {"exe": "python.exe" if platform == "windows" else "python"},
    }
    return SimpleNamespace(
        schema_version="2.0",
        package={"ecosystem": "pypi", "name": "pkg", "version": "1.0"},
        analysis={
            "status": "completed",
            "distribution_type": "sdist",
            "import_candidates": ["pkg"],
            "import_module": "pkg",
            "install_succeeded": True,
            "dist_info_present": True,
            "observation_gaps": [],
        },
        errors=[],
        summary={"process_events": 1, "file_events": 0, "network_events": 0, "dns_queries": 0},
        sandbox=sandbox,
        collector_status=collector_status,
        signals={"events": [event], "summary": {"counts": {"commands": 1}, "notable": []}},
        stages=[_stage("install", "succeeded"), _stage("import:pkg", "succeeded")],
        # The raw events the verdict policy reads come from `behavior` (both runtimes
        # fill it with the same common contract).
        behavior={"processes": [event]},
        filesystem_diff={"created": [], "modified": [], "deleted": []},
    )


def test_both_target_runs_only_linux_when_windows_runtime_is_not_enabled(
    monkeypatch, artifact_id, tmp_path
):
    monkeypatch.delenv("PYPI_WINDOWS_RUNTIME_ENABLED", raising=False)
    route = SimpleNamespace(target="both", tier="T3", reason="both", evidence=[])
    linux_report = _successful_platform_report("linux", "process.exec")
    calls = []
    monkeypatch.setattr(pypi_adapter, "_platform_verdict", lambda path, **_kw: route)
    monkeypatch.setattr(
        pypi_adapter,
        "_import_analyze_package",
        lambda *_a: lambda **kwargs: calls.append("linux") or linux_report,
    )
    monkeypatch.setattr(
        pypi_adapter,
        "_analyze_windows_package",
        lambda **kwargs: pytest.fail("disabled Windows runtime must not be called"),
    )

    bundle = pypi_adapter.build_pypi_signal_bundle(
        work_root=tmp_path / "data",
        artifact_path=tmp_path / "pkg.tar.gz",
        artifact_id=artifact_id,
        package_name="pkg",
        package_version="1.0",
    )

    assert calls == ["linux"]
    assert bundle.outcome is StageOutcome.SUCCEEDED
    routing = next(s for s in bundle.signals if s.signal_type == "dast.pypi.runtime-routing")
    assert routing.payload["target"] == "both"
    assert routing.payload["attempted_platforms"] == ["linux"]
    assert routing.payload["executed_platforms"] == ["linux"]
    assert routing.payload["skipped_platforms"] == {"windows": "feature_disabled"}


def test_windows_observation_gaps_reach_execution_and_summary_policy(artifact_id):
    report = _successful_platform_report("windows", "process.exec")
    report.analysis["observation_gaps"] = ["sysmon channel silent: dns"]

    bundle = pypi_adapter._report_to_signal_bundle(
        report, artifact_id=artifact_id, producer=PRODUCER
    )

    summary = next(signal for signal in bundle.signals if signal.signal_type == "dast-summary")
    assert "sysmon channel silent: dns" in summary.payload["severity_policy"]["observation_gaps"]
    assert summary.payload["review_required"] is True


def test_both_platforms_run_and_merge_into_one_bundle(monkeypatch, artifact_id, tmp_path):
    monkeypatch.setenv("PYPI_WINDOWS_RUNTIME_ENABLED", "true")
    route = SimpleNamespace(
        target="both",
        tier="T3",
        reason="Windows behavior plus a Linux-capable path",
        evidence=[SimpleNamespace(file="pkg.py", line=1, marker="platform-gate", excerpt="if")],
    )
    # SimpleNamespace evidence has no serializer; exercise the same payload shape
    # PlatformVerdict.as_payload returns.
    route.as_payload = lambda: {
        "target": "both",
        "tier": "T3",
        "reason": route.reason,
        "signal_type": "py-multi-platform-execution",
        "evidence": [{"file": "pkg.py", "line": 1, "marker": "platform-gate", "excerpt": "if"}],
    }
    linux_report = _successful_platform_report("linux", "process.exec")
    windows_report = _successful_platform_report("windows", "process.exec")
    calls = []

    monkeypatch.setattr(pypi_adapter, "_platform_verdict", lambda path, **_kw: route)
    monkeypatch.setattr(
        pypi_adapter,
        "_import_analyze_package",
        lambda *_a: lambda **kwargs: calls.append("linux") or linux_report,
    )
    monkeypatch.setattr(
        pypi_adapter,
        "_analyze_windows_package",
        lambda **kwargs: calls.append("windows") or windows_report,
    )

    bundle = pypi_adapter.build_pypi_signal_bundle(
        work_root=tmp_path / "data",
        artifact_path=tmp_path / "pkg.tar.gz",
        artifact_id=artifact_id,
        package_name="pkg",
        package_version="1.0",
    )

    assert calls == ["linux", "windows"]
    assert bundle.outcome is StageOutcome.SUCCEEDED
    routing = next(s for s in bundle.signals if s.signal_type == "dast.pypi.runtime-routing")
    assert routing.payload["target"] == "both"
    assert routing.payload["attempted_platforms"] == ["linux", "windows"]
    assert routing.payload["executed_platforms"] == ["linux", "windows"]
    assert routing.payload["evidence"][0]["marker"] == "platform-gate"
    assert {
        stage.name.split(":", 1)[0]
        for stage in (bundle.execution.stages if bundle.execution else [])
    } == {
        "linux",
        "windows",
    }
    assert len([s for s in bundle.signals if s.signal_type == "dast-summary"]) == 1
    raw = [
        s
        for s in bundle.signals
        if s.signal_type not in ("dast-summary", "dast.pypi.runtime-routing")
    ]
    assert {s.payload["execution_platform"] for s in raw} == {"linux", "windows"}


def test_both_keeps_linux_evidence_when_windows_fails(monkeypatch, artifact_id, tmp_path):
    monkeypatch.setenv("PYPI_WINDOWS_RUNTIME_ENABLED", "true")
    route = SimpleNamespace(target="both", tier="T3", reason="both", evidence=[])
    linux_report = _successful_platform_report("linux", "process.exec")
    monkeypatch.setattr(pypi_adapter, "_platform_verdict", lambda path, **_kw: route)
    monkeypatch.setattr(
        pypi_adapter, "_import_analyze_package", lambda *_a: lambda **kwargs: linux_report
    )
    monkeypatch.setattr(
        pypi_adapter,
        "_analyze_windows_package",
        lambda **kwargs: (_ for _ in ()).throw(RuntimeError("guest unavailable")),
    )

    bundle = pypi_adapter.build_pypi_signal_bundle(
        work_root=tmp_path / "data",
        artifact_path=tmp_path / "pkg.tar.gz",
        artifact_id=artifact_id,
        package_name="pkg",
        package_version="1.0",
    )

    assert bundle.outcome is StageOutcome.PARTIAL
    assert "guest unavailable" in (bundle.error or "")
    assert any(s.payload.get("execution_platform") == "linux" for s in bundle.signals)
    routing = next(s for s in bundle.signals if s.signal_type == "dast.pypi.runtime-routing")
    assert routing.payload["attempted_platforms"] == ["linux", "windows"]
    assert routing.payload["executed_platforms"] == ["linux"]
    summary = next(s for s in bundle.signals if s.signal_type == "dast-summary")
    assert summary.payload["review_required"] is True
    assert any("windows analysis incomplete" in gap for gap in summary.payload["observation_gaps"])


def test_build_pypi_signal_bundle_refuses_an_unknown_report_schema(
    monkeypatch, artifact_id, tmp_path
):
    """Report 2.0 dropped `findings`, and consumers keyed on its rule ids
    went quiet without an error. A report version this adapter was not written for
    must fail loudly instead of being read as if nothing was found."""
    report = SimpleNamespace(schema_version="1.0", analysis={"status": "completed"})
    monkeypatch.setattr(
        pypi_adapter, "_import_analyze_package", lambda *_a: lambda **kwargs: report
    )

    bundle = pypi_adapter.build_pypi_signal_bundle(
        work_root=tmp_path / "data",
        artifact_path=tmp_path / "pkg.whl",
        artifact_id=artifact_id,
        package_name="left-pad",
        package_version="1.3.0",
    )
    assert bundle.outcome is StageOutcome.FAILED
    assert "schema_version" in (bundle.error or "")

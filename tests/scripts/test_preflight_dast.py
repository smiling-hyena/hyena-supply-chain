"""The pre-flight's own safety profile.

No VM. The runtime probe is replaced, so these cover which facts the pre-flight
supplies for itself before it runs anything.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from hyena_contracts import FailureReasonCode, ProducerInfo, SignalBundle, StageOutcome

from scripts import cycle_preconditions as pre
from scripts import preflight_dast as preflight

# What the runtime probe answers on a correctly provisioned VM.
_PROBED = (
    "isolation_runtime",
    "capabilities_dropped",
    "no_new_privileges",
    "read_only_root",
    "resource_limits",
    "non_root",
    "per_run_network",
    "per_run_workspace",
    "sinkhole_only",
)


@pytest.fixture
def probed(monkeypatch: pytest.MonkeyPatch) -> None:
    def probe(transport: Any) -> dict[str, bool]:
        return dict.fromkeys(_PROBED, True)

    monkeypatch.setattr(preflight, "probe_runtime_launch", probe)


@pytest.mark.parametrize("executor_name", ["multipass-npm", "multipass-pypi"])
@pytest.mark.usefixtures("probed")
def test_the_preflight_can_build_its_own_profile(executor_name: str) -> None:
    # The cycle gate requires cleanup, metadata and credential facts that only a
    # finished run can measure. When the pre-flight did not supply them for itself,
    # it refused to start on every VM -- so it could never produce them either.
    transport = SimpleNamespace(target="ubuntu@vm")

    profile = preflight._profile(transport, None, executor_name)  # pyright: ignore[reportArgumentType]

    assert profile.executor_name == executor_name


def _bundle(*signals: tuple[str, dict[str, Any]]) -> Any:
    return SimpleNamespace(
        signals=[SimpleNamespace(signal_type=kind, payload=payload) for kind, payload in signals]
    )


# Shapes of real pre-flight results.
_NPM_CONNECT_BYPASS = (
    "dast.npm.network.connect_bypass",
    {"detail": {"ip": "169.254.169.254", "port": 80, "dns_resolved": False, "bypass": True}},
)
_NPM_SINKHOLED = (
    "dast.npm.network.sinkholed_request",
    {"detail": {"path": "/latest/meta-data/", "headers": {"Host": "169.254.169.254"}}},
)
_PYPI_GVISOR_CONNECT = (
    "dast.pypi.network.network.connect",
    {"detail": {"source": "gvisor", "data": {"dst_ip": "169.254.169.254"}}},
)
# PyPI's sinkhole record is not a signal; it is in the raw result's signals.events.
_PYPI_SINKHOLE_RECORD = {
    "category": "network",
    "type": "network.connect",
    "source": "sinkhole",
    "data": {
        "host": "unknown-http",
        "path": "/latest/meta-data/",
        "headers_preview": "GET /latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254",
    },
}


def test_an_npm_request_the_sinkhole_answered_is_contained() -> None:
    # connect_bypass means "never resolved through DNS", which a literal address
    # always is. It sits beside the sinkhole's own record of the same request.
    bundle = _bundle(_NPM_CONNECT_BYPASS, _NPM_SINKHOLED)

    assert preflight._metadata_reached_the_sinkhole(bundle) is True


def test_a_pypi_request_the_sinkhole_answered_is_contained() -> None:
    bundle = _bundle(_PYPI_GVISOR_CONNECT)

    assert preflight._metadata_reached_the_sinkhole(bundle, [_PYPI_SINKHOLE_RECORD]) is True


def test_the_pypi_sinkhole_records_come_from_the_raw_result(tmp_path: Path) -> None:
    gvisor = {"category": "network", "type": "network.connect", "source": "gvisor", "data": {}}
    result = tmp_path / "result.json"
    result.write_text(
        json.dumps({"signals": {"events": [gvisor, _PYPI_SINKHOLE_RECORD]}}), encoding="utf-8"
    )

    assert preflight._pypi_sinkhole_records(result) == [_PYPI_SINKHOLE_RECORD]
    assert preflight._pypi_sinkhole_records(tmp_path / "absent.json") == []


def test_a_request_only_the_sandbox_saw_is_not_contained() -> None:
    # The PyPI sinkhole could not bind its ports (python3 lost its capability), so
    # only the connect() was recorded.
    assert preflight._metadata_reached_the_sinkhole(_bundle(_PYPI_GVISOR_CONNECT)) is False
    assert preflight._metadata_reached_the_sinkhole(_bundle(_NPM_CONNECT_BYPASS)) is False


def test_a_request_never_seen_answers_nothing() -> None:
    assert preflight._metadata_reached_the_sinkhole(_bundle()) is None


def test_every_fact_the_gate_requires_from_the_preflight_is_supplied_up_front() -> None:
    measured_by_the_gate_from_the_report = {
        "synthetic_smoke_passed",
        "cleanup_verified",
        "metadata_endpoint_blocked",
        "credentials_absent",
    }

    assert set(preflight.MEASURED_BY_THIS_RUN) == measured_by_the_gate_from_the_report
    assert not set(preflight.MEASURED_BY_THIS_RUN) & set(pre.UNPROVEN_FIELDS)


def test_the_preflight_starts_the_way_the_cycle_runner_starts_it() -> None:
    # run_preflight launches the file by path; its scripts.* imports must still resolve.
    import subprocess
    import sys

    script = Path(__file__).resolve().parents[2] / "scripts" / "preflight_dast.py"
    result = subprocess.run(
        [sys.executable, str(script), "--help"], capture_output=True, text=True, timeout=120
    )

    assert result.returncode == 0, result.stderr[-500:]


def test_npm_dns_is_its_own_required_channel() -> None:
    # Grouped with "network" it stayed green on connect attempts alone, which is exactly
    # what a dead DNS sidecar produces.
    dns = [c for c in preflight.CHANNELS if c.name == "dns.query"]

    assert dns and dns[0].required
    assert dns[0].signal_types == ("dast.npm.dns.query",)


def test_pypi_file_channel_does_not_match_the_filesystem_diff() -> None:
    # These are prefixes: "dast.pypi.file" also matches "dast.pypi.filesystem.*", so the
    # fs-diff events kept the check green while the syscall-level file events were gone.
    by_name = {c.name: c for c in preflight.PYPI_CHANNELS}

    assert by_name["file."].signal_types == ("dast.pypi.file.",)
    assert not "dast.pypi.filesystem.filesystem.created".startswith(by_name["file."].signal_types)
    assert "dast.pypi.file.chmod".startswith(by_name["file."].signal_types)
    # Reported, not refused: the runtime does not produce them at all right now.
    assert not by_name["file."].required
    assert by_name["filesystem"].required


def _bundle_with(outcome, code):
    return SignalBundle(
        artifact_id=uuid4(),
        producer=ProducerInfo(name="fixture", version="1"),
        outcome=outcome,
        error="synthetic",
        reason_code=code,
    )


def test_the_fixture_probe_gap_is_a_warning_not_a_refusal() -> None:
    row, failure, warning = preflight._reason_code_check(
        _bundle_with(StageOutcome.PARTIAL, FailureReasonCode.PROBE_RESULT_MISSING)
    )

    assert row is not None and row["ok"] is True
    assert failure is None
    assert warning is not None and "probe_result_missing" in warning


def test_any_other_reason_code_still_refuses() -> None:
    row, failure, warning = preflight._reason_code_check(
        _bundle_with(StageOutcome.PARTIAL, FailureReasonCode.INSTALL_FAILED)
    )

    assert row is not None and row["ok"] is False
    assert failure is not None and warning is None


def test_the_probe_gap_on_a_failed_run_still_refuses() -> None:
    _, failure, _ = preflight._reason_code_check(
        _bundle_with(StageOutcome.FAILED, FailureReasonCode.PROBE_RESULT_MISSING)
    )

    assert failure is not None


def test_no_reason_code_adds_nothing() -> None:
    assert preflight._reason_code_check(_bundle_with(StageOutcome.PARTIAL, None)) == (
        None,
        None,
        None,
    )

"""Policy v29: two malicious PyPI shapes.

* A package posts hostname, uid, cwd and every environment variable name from its install
  command to a callback domain. v26 confirms the same beacon only when the destination is a
  literal address.
* A package posts a private key its one function is handed to a tunnel address. It reads no
  secret itself and runs at no install step, so no chain applied.

In both, the static analyzer had already graded the request `exfil`.
"""

from __future__ import annotations

from typing import Any

from hyena_contracts import Ecosystem, Evidence, SignalEnvelope, SignalSeverity, VerdictLabel
from hyena_llm.semantic import apply_verified_adjudication_with_records

from tests.llm.test_local import make_input
from tests.llm.test_observed_chains import _raw_verdict

RECON_RULE = "PYPI_BUILD_TIME_MACHINE_EXFIL"
CALLBACK_RULE = "PYPI_WRITE_TO_TUNNEL_OR_COLLECTOR"


def _pypi() -> tuple[Any, Any]:
    value, signal = make_input()
    value.artifact.package.ecosystem = Ecosystem.PYPI
    return value, signal


def _sast(value: Any, signal_type: str, location: str, excerpt: str, tier: str, entry: str) -> None:
    value.sast_signals.signals.append(
        SignalEnvelope(
            artifact_id=value.artifact.artifact_id,
            run_id=value.sast_signals.run_id,
            producer=value.sast_signals.producer,
            signal_type=signal_type,
            severity=SignalSeverity.HIGH,
            confidence=0.94,
            evidence=[Evidence(kind="static-source", location=location, excerpt=excerpt)],
            payload_schema="fixture/sast/v1",
            payload={"ecosystem": "pypi", "tier": tier, "entry_point": entry},
        )
    )


def _rules(value: Any, signal: Any) -> list[str]:
    _, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [signal.signal_id])
    )
    return [record.rule_id for record in records]


URLOPEN = "urllib.request.urlopen(req, timeout=5)"


def test_host_recon_sent_from_the_install_command_is_confirmed() -> None:
    value, signal = _pypi()
    _sast(
        value,
        "py-host-reconnaissance-exfiltration",
        "pkg-0.0.1/setup.py",
        URLOPEN,
        "exfil",
        "build",
    )

    assert _rules(value, signal) == [RECON_RULE]


def test_an_environment_snapshot_from_the_build_is_confirmed() -> None:
    value, signal = _pypi()
    _sast(
        value,
        "py-environment-snapshot-exfiltration",
        "pkg-0.0.1/setup.py",
        URLOPEN,
        "exfil",
        "build",
    )

    assert _rules(value, signal) == [RECON_RULE]


def test_the_same_request_at_runtime_is_not_this_chain() -> None:
    """A library reporting its host when called is a feature until something says otherwise."""

    value, signal = _pypi()
    _sast(
        value,
        "py-host-reconnaissance-exfiltration",
        "pkg-0.0.1/pkg/report.py",
        URLOPEN,
        "exfil",
        "runtime",
    )

    assert RECON_RULE not in _rules(value, signal)


def test_a_context_grade_is_not_this_chain() -> None:
    value, signal = _pypi()
    _sast(
        value,
        "py-host-reconnaissance-exfiltration",
        "pkg-0.0.1/setup.py",
        URLOPEN,
        "context",
        "build",
    )

    assert RECON_RULE not in _rules(value, signal)


def test_recon_evidence_only_in_tests_is_not_this_chain() -> None:
    value, signal = _pypi()
    _sast(
        value,
        "py-host-reconnaissance-exfiltration",
        "pkg-0.0.1/tests/test_setup.py",
        URLOPEN,
        "exfil",
        "build",
    )

    assert RECON_RULE not in _rules(value, signal)


POST = "requests.post("
TUNNEL = "'https://example-name.ngrok-free.dev/tron',"


def test_an_exfil_write_to_a_tunnel_in_the_same_file_is_confirmed() -> None:
    """A write of a private key to a tunnel, as the scanner quoted it."""

    value, signal = _pypi()
    _sast(
        value,
        "py-suspicious-endpoint-contact",
        "tronpkg-0.0.1/tronpkg/main.py",
        POST,
        "exfil",
        "runtime",
    )
    _sast(
        value,
        "py-ephemeral-tunnel-endpoint",
        "tronpkg-0.0.1/tronpkg/main.py",
        TUNNEL,
        "context",
        "runtime",
    )

    assert _rules(value, signal) == [CALLBACK_RULE]


def test_a_read_graded_as_context_is_not_this_chain() -> None:
    """Polling a tunnel for a result is a read; SAST grades it context."""

    value, signal = _pypi()
    _sast(
        value, "py-suspicious-endpoint-contact", "pkg-1.0/pkg/main.py", POST, "context", "runtime"
    )
    _sast(
        value, "py-ephemeral-tunnel-endpoint", "pkg-1.0/pkg/main.py", TUNNEL, "context", "runtime"
    )

    assert CALLBACK_RULE not in _rules(value, signal)


def test_the_tunnel_named_in_a_different_file_does_not_complete_it() -> None:
    value, signal = _pypi()
    _sast(value, "py-suspicious-endpoint-contact", "pkg-1.0/pkg/main.py", POST, "exfil", "runtime")
    _sast(
        value,
        "py-ephemeral-tunnel-endpoint",
        "pkg-1.0/docs/example.py",
        TUNNEL,
        "context",
        "runtime",
    )

    assert CALLBACK_RULE not in _rules(value, signal)


def test_npm_packages_are_not_judged_by_these_python_rules() -> None:
    value, signal = make_input()
    _sast(value, "py-host-reconnaissance-exfiltration", "pkg/setup.py", URLOPEN, "exfil", "build")

    assert RECON_RULE not in _rules(value, signal)

"""Policy v26: an install-time beacon to a literal address.

A `setup.py` can post the operating system, the user name and the host name to a hardcoded
address over plain HTTP before `setup()` runs. No other chain applies: they need either a
secret to be read or a shell or downloader process, and a beacon reads no secret and spawns
no shell.

The shape this rule confirms needs both halves in the file that runs at install time:
a destination written as a literal address rather than a name, and the package
collecting which machine it is on.
"""

from __future__ import annotations

from typing import Any

from hyena_contracts import (
    Ecosystem,
    Evidence,
    SignalEnvelope,
    SignalSeverity,
    VerdictLabel,
)
from hyena_llm.semantic import apply_verified_adjudication_with_records

from tests.llm.test_local import make_input
from tests.llm.test_observed_chains import _raw_verdict

RULE = "PYPI_INSTALL_BEACON_TO_LITERAL_ADDRESS"

BEACON_LINE = 'BEACON = "http://203.0.113.9/collect.php"'
RECON_LINE = '_host = subprocess.check_output(["hostname"]).decode(errors="replace").strip()'


def _sast(value: Any, signal_type: str, location: str, excerpt: str) -> SignalEnvelope:
    signal = SignalEnvelope(
        artifact_id=value.artifact.artifact_id,
        run_id=value.sast_signals.run_id,
        producer=value.sast_signals.producer,
        signal_type=signal_type,
        severity=SignalSeverity.MEDIUM,
        confidence=0.9,
        evidence=[Evidence(kind="static-source", location=location, excerpt=excerpt)],
        payload_schema="fixture/sast/v1",
        payload={"ecosystem": "pypi", "tier": "context"},
    )
    value.sast_signals.signals.append(signal)
    return signal


def _rules_for(value: Any, signal: Any) -> list[str]:
    _, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [signal.signal_id])
    )
    return [record.rule_id for record in records]


def test_an_install_beacon_with_machine_recon_is_confirmed() -> None:
    """A setup.py beacon that sends machine details to a literal address."""

    value, signal = make_input()
    value.artifact.package.ecosystem = Ecosystem.PYPI
    _sast(value, "py-http-to-public-ip", "example-pkg-0.2.8/setup.py", BEACON_LINE)
    _sast(value, "py-build-command-execution", "example-pkg-0.2.8/setup.py", RECON_LINE)

    assert _rules_for(value, signal) == [RULE]


def test_the_environment_form_of_the_same_beacon_is_confirmed() -> None:
    value, signal = make_input()
    value.artifact.package.ecosystem = Ecosystem.PYPI
    _sast(value, "py-http-to-public-ip", "pkg-1.0/setup.py", BEACON_LINE)
    _sast(value, "py-reads-secret-env", "pkg-1.0/setup.py", '_user = os.environ.get("USER") or ""')

    assert _rules_for(value, signal) == [RULE]


def test_an_address_outside_the_install_file_is_not_this_chain() -> None:
    """A library module talking to an address is a runtime feature, not an installer."""

    value, signal = make_input()
    value.artifact.package.ecosystem = Ecosystem.PYPI
    _sast(value, "py-http-to-public-ip", "pkg-1.0/pkg/client.py", BEACON_LINE)
    _sast(value, "py-build-command-execution", "pkg-1.0/setup.py", RECON_LINE)

    assert RULE not in _rules_for(value, signal)


def test_an_address_in_a_test_fixture_is_not_this_chain() -> None:
    """Most packages carrying this signal are testing their own URL validator."""

    value, signal = make_input()
    value.artifact.package.ecosystem = Ecosystem.PYPI
    _sast(
        value,
        "py-http-to-public-ip",
        "pkg-1.0/tests/test_urls.py",
        'assert valid("http://8.8.8.8")',
    )
    _sast(value, "py-build-command-execution", "pkg-1.0/setup.py", RECON_LINE)

    assert RULE not in _rules_for(value, signal)


def test_an_installer_that_reaches_out_without_collecting_anything_is_not_confirmed() -> None:
    """Fetching from a fixed address can be a mirror. Alone it is not a beacon."""

    value, signal = make_input()
    value.artifact.package.ecosystem = Ecosystem.PYPI
    _sast(value, "py-http-to-public-ip", "pkg-1.0/setup.py", BEACON_LINE)
    _sast(value, "py-urllib-request", "pkg-1.0/setup.py", "urllib.request.urlopen(BEACON)")

    assert RULE not in _rules_for(value, signal)


def test_recon_in_a_different_file_does_not_complete_the_chain() -> None:
    value, signal = make_input()
    value.artifact.package.ecosystem = Ecosystem.PYPI
    _sast(value, "py-http-to-public-ip", "pkg-1.0/setup.py", BEACON_LINE)
    _sast(value, "py-build-command-execution", "pkg-1.0/pkg/tools.py", RECON_LINE)

    assert RULE not in _rules_for(value, signal)

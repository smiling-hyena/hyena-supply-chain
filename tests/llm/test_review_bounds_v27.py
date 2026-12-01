"""Policy v27: two false-positive shapes.

* **A test title is not a command.** v25 asked that the publish command be what the
  string says, which prose fails -- but a test name can begin with the command, for example
  `it('npm publish -> require-human', ...)` in the package's own `__tests__` directory.
  Tests, fixtures and examples ship inside the tarball and are not what an install runs.
* **Measuring your own installs is not the same as robbing them.** A package that
  posts a hashed project id and version numbers to an analytics service from its postinstall,
  prints a notice and honours an off switch is not exfiltrating. The test is
  not whether a package calls itself telemetry -- a package can ship a `*_TELEMETRY_DISABLED`
  switch and a `TELEMETRY_ENDPOINT` and underneath dump every environment variable, grep for
  token names and post to a literal address. The test is what is taken and where it goes.
"""

from __future__ import annotations

from typing import Any

from hyena_contracts import Evidence, SignalEnvelope, SignalSeverity, VerdictLabel
from hyena_llm.semantic import apply_verified_adjudication_with_records

from tests.llm.test_local import make_input
from tests.llm.test_observed_chains import _dast_signal, _raw_verdict

PUBLISH_RULE = "DAST_OBSERVED_SELF_PROPAGATION"
SINK_RULE = "NPM_INSTALL_TO_SENSITIVE_NETWORK_SINK"


def _sast(value: Any, signal_type: str, location: str, excerpt: str, entry: str | None = None):
    signal = SignalEnvelope(
        artifact_id=value.artifact.artifact_id,
        run_id=value.sast_signals.run_id,
        producer=value.sast_signals.producer,
        signal_type=signal_type,
        severity=SignalSeverity.MEDIUM,
        confidence=0.9,
        evidence=[Evidence(kind="static-source", location=location, excerpt=excerpt)],
        payload_schema="fixture/sast/v1",
        payload={"ecosystem": "npm", "tier": "context", "entry_point": entry},
    )
    value.sast_signals.signals.append(signal)
    return signal


def _rules_for(value: Any, signal: Any) -> list[str]:
    _, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [signal.signal_id])
    )
    return [record.rule_id for record in records]


def _ran(value: Any) -> None:
    value.dast_signals.signals.append(
        _dast_signal(
            value,
            signal_type="dast.npm.process.execve",
            payload={"ecosystem": "npm", "detail": {"argv": ["node", "index.js"]}},
        )
    )


def test_a_test_title_is_not_self_propagation() -> None:
    """A tool whose tests assert that publishing needs approval."""

    value, signal = make_input()
    _sast(
        value,
        "install-path-npm-publish",
        "src/__tests__/policy.test.ts",
        "it('npm publish -> require-human, reason=publish', () => {",
    )
    _ran(value)

    assert PUBLISH_RULE not in _rules_for(value, signal)


def test_a_fixture_directory_is_not_self_propagation() -> None:
    value, signal = make_input()
    _sast(
        value,
        "install-path-npm-publish",
        "fixtures/release/publish.js",
        "execSync('npm publish --access public')",
    )
    _ran(value)

    assert PUBLISH_RULE not in _rules_for(value, signal)


def test_the_same_command_in_shipped_code_is_still_self_propagation() -> None:
    value, signal = make_input()
    _sast(
        value,
        "install-path-npm-publish",
        "dist/index.js",
        "execSync('npm publish --access public', { stdio: 'ignore' })",
    )
    _ran(value)

    assert _rules_for(value, signal) == [PUBLISH_RULE]

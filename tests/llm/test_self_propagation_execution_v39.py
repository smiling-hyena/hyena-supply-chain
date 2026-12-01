"""Policy v39: self-propagation needs the package's own execution.

A fork of a process manager was confirmed self-propagating on its `pm2 publish` command --
which bumps the version and publishes only after a Y/N prompt -- with the sandbox's own
`touch /tmp/.dast-start` cited as the observed execution. The harness's records are in
every run, so on their own they made the rule purely static.
"""

from __future__ import annotations

from hyena_contracts import Evidence, SignalEnvelope, SignalSeverity, VerdictLabel
from hyena_llm.semantic import apply_verified_adjudication_with_records

from tests.llm.test_local import make_input
from tests.llm.test_observed_chains import _dast_signal, _raw_verdict

RULE = "DAST_OBSERVED_SELF_PROPAGATION"
PUBLISH = "sexec('npm publish', function(code) {"


def _rules(*dast_details: dict[str, object]) -> list[str]:
    value, _ = make_input()
    value.sast_signals.signals.append(
        SignalEnvelope(
            artifact_id=value.artifact.artifact_id,
            run_id=value.sast_signals.run_id,
            producer=value.sast_signals.producer,
            signal_type="install-path-npm-publish",
            severity=SignalSeverity.LOW,
            confidence=0.8,
            evidence=[
                Evidence(kind="static-source", location="lib/API/Modules/NPM.js", excerpt=PUBLISH)
            ],
            payload_schema="fixture/sast/v1",
            payload={"ecosystem": "npm", "tier": "context"},
        )
    )
    for detail in dast_details:
        value.dast_signals.signals.append(
            _dast_signal(
                value,
                signal_type="dast.npm.process.execve",
                payload={"ecosystem": "npm", "detail": detail},
            )
        )
    _, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [])
    )
    return [record.rule_id for record in records]


def test_the_harness_alone_is_not_the_package_executing() -> None:
    harness = [
        {"pid": 2, "ppid": 1, "argv": ["touch", "/tmp/.dast-start"]},
        {"pid": 4, "ppid": 1, "argv": ["chmod", "600", "/home/node/.aws/credentials"]},
        {"pid": 1, "ppid": 0, "argv": ["sleep", "900"]},
    ]

    assert RULE not in _rules(*harness)


def test_the_package_running_still_confirms() -> None:
    assert _rules(
        {"pid": 2, "ppid": 1, "argv": ["touch", "/tmp/.dast-start"]},
        {"pid": 60, "ppid": 59, "argv": ["node", "index.js"]},
    ) == [RULE]

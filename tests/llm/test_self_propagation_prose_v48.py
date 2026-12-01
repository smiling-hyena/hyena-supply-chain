"""Policy v48: a sentence that starts with `npm publish` is not the command.

DAST_OBSERVED_SELF_PROPAGATION must not fire on one line of a release-gate smoke script:
    const slugB = deriveSlug('npm publish stays manual');
It passes every excerpt check: a call, a quote, the command first. Two things are wrong,
and each is fixed on its own -- a smoke script is test material, and a string that goes on
in words after the command is prose. Requiring that `npm publish` was seen running in the
sandbox is not an option: worms may never reach `npm publish` there.
"""

from __future__ import annotations

import pytest
from hyena_contracts import Evidence, SignalEnvelope, SignalSeverity, VerdictLabel
from hyena_llm.semantic import apply_verified_adjudication_with_records

from tests.llm.test_local import make_input
from tests.llm.test_observed_chains import _dast_signal, _raw_verdict

RULE = "DAST_OBSERVED_SELF_PROPAGATION"


def _rules(location: str, excerpt: str) -> list[str]:
    value, _ = make_input()
    value.sast_signals.signals.append(
        SignalEnvelope(
            artifact_id=value.artifact.artifact_id,
            run_id=value.sast_signals.run_id,
            producer=value.sast_signals.producer,
            signal_type="install-path-npm-publish",
            severity=SignalSeverity.LOW,
            confidence=0.8,
            evidence=[Evidence(kind="static-source", location=location, excerpt=excerpt)],
            payload_schema="fixture/sast/v1",
            payload={"ecosystem": "npm", "tier": "context", "entry_point": "broad"},
        )
    )
    value.dast_signals.signals.append(
        _dast_signal(
            value,
            signal_type="dast.npm.process.execve",
            payload={"detail": {"pid": 74, "ppid": 67, "argv": ["/bin/sh", "-c", "node index.js"]}},
        )
    )
    _, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [])
    )
    return [record.rule_id for record in records]


def test_the_prose_line_does_not_confirm() -> None:
    line = "const slugB = deriveSlug('npm publish stays manual');"
    assert RULE not in _rules("scripts/smoke-run-chain.js", line)


def test_a_sentence_after_the_command_does_not_confirm_outside_a_test_file() -> None:
    assert RULE not in _rules("src/policy.js", "label('npm publish stays manual')")


def test_a_smoke_script_is_test_material() -> None:
    assert RULE not in _rules(
        "scripts/smoke-run-chain.js", "execSync('npm publish --access public')"
    )


@pytest.mark.parametrize(
    "excerpt",
    [
        "execSync('npm publish --access public')",
        "await te(`npm publish ${dir}`)",
        "exec('npm publish dist')",
        "exec('cd pkg && npm publish')",
    ],
)
def test_a_real_command_still_confirms(excerpt: str) -> None:
    assert RULE in _rules("lib/worm.js", excerpt)

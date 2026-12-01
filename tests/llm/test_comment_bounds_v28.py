"""Policy v28: a comment describes a command, it does not run one.

A shell comment in a release script --
`# self-publishes correctly on its own (\\`pnpm publish\\` from the repo root).` --
reads as a call at "own (" and the backtick opens what looks like a command string, so
both earlier checks (v25 command-first, v27 test paths) would pass. The line is never code.
"""

from __future__ import annotations

from hyena_contracts import Evidence, SignalEnvelope, SignalSeverity, VerdictLabel
from hyena_llm.semantic import apply_verified_adjudication_with_records

from tests.llm.test_local import make_input
from tests.llm.test_observed_chains import _dast_signal, _raw_verdict

RULE = "DAST_OBSERVED_SELF_PROPAGATION"


def _run(location: str, excerpt: str) -> list[str]:
    value, signal = make_input()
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
            payload={"ecosystem": "npm", "tier": "context"},
        )
    )
    value.dast_signals.signals.append(
        _dast_signal(
            value,
            signal_type="dast.npm.process.execve",
            payload={"ecosystem": "npm", "detail": {"argv": ["node", "index.js"]}},
        )
    )
    _, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [signal.signal_id])
    )
    return [record.rule_id for record in records]


def test_a_shell_comment_is_not_self_propagation() -> None:
    """The case exactly as the scanner quoted it."""

    rules = _run(
        "scripts/publish.sh",
        "# self-publishes correctly on its own (`pnpm publish` from the repo root).",
    )

    assert RULE not in rules


def test_a_javascript_comment_is_not_self_propagation() -> None:
    assert RULE not in _run("dist/release.js", "// then run(`npm publish --access public`)")


def test_a_block_comment_line_is_not_self_propagation() -> None:
    assert RULE not in _run("dist/release.js", " * exec('npm publish') is called by CI")


def test_the_same_command_as_code_is_still_self_propagation() -> None:
    assert _run("dist/index.js", "execSync('npm publish --access public')") == [RULE]

"""Policy v59: the explained-capabilities rule is tightened and the model input drops
three things that said nothing about the package.

The model's suspicious label on legitimate packages can rise when the input changes (a new
static signal with an unresolved destination, and summary counts the harness fills for every
run), and the v57 rule that cleared them could also clear malicious packages. These tests pin
the two tightened spots and the three input changes with synthetic fixtures.
"""

from __future__ import annotations

from typing import Any

from hyena_contracts import VerdictLabel
from hyena_llm import apply_verified_adjudication_with_records
from hyena_llm.semantic import model_input

from tests.llm.test_chain_bounds_v19 import _sast
from tests.llm.test_local import make_input
from tests.llm.test_observed_chains import _dast_signal, _raw_verdict


def _final(value, cited, label=VerdictLabel.SUSPICIOUS, probability=None):
    raw = _raw_verdict(value, label, [s.signal_id for s in cited])
    if probability is not None:
        raw = raw.model_copy(update={"probability_score": probability})
    final, records = apply_verified_adjudication_with_records(value, raw)
    return final.label, [r.rule_id for r in records]


def test_a_type_that_is_both_source_and_sink_alone_is_not_explained() -> None:
    value, _ = make_input()
    flow = _sast(value, "credential-flows-to-network")

    assert _final(value, [flow]) == (VerdictLabel.SUSPICIOUS, [])


def test_a_confident_suspicion_is_not_cleared() -> None:
    value, _ = make_input()
    env = _sast(value, "reads-env-vars")
    assert _final(value, [env], probability=0.3)[0] is VerdictLabel.BENIGN

    value, _ = make_input()
    env = _sast(value, "reads-env-vars")
    assert _final(value, [env], probability=0.7)[0] is VerdictLabel.INSUFFICIENT_EVIDENCE

    value, _ = make_input()
    env = _sast(value, "reads-env-vars")
    label, rules = _final(value, [env], probability=0.9)
    assert label is VerdictLabel.SUSPICIOUS
    assert "EXPLAINED_CAPABILITIES_TO_BENIGN" not in rules


def _visible(value) -> tuple[set[str], dict]:
    result: Any = model_input(value)
    types = {
        signal["signal_type"]
        for bundle in ("sast_signals", "dast_signals")
        for signal in result[bundle]["signals"]
    }
    return types, result


def test_the_model_no_longer_sees_a_signal_with_an_unresolved_destination() -> None:
    value, _ = make_input()
    _sast(value, "network-call-dynamic-destination")
    _sast(value, "outbound-http-request")

    types, _ = _visible(value)

    assert "network-call-dynamic-destination" not in types
    assert "outbound-http-request" in types


def test_summary_counts_that_say_nothing_about_the_package_are_hidden() -> None:
    value, _ = make_input()
    value.dast_signals.signals.append(
        _dast_signal(
            value,
            signal_type="dast-summary",
            payload={
                "counts": {
                    "agent_config_writes": 0,
                    "dependency_shell_spawns": 0,
                    "chmod_attempts": 1,
                    "chmod_successes": 1,
                    "shell_spawns": 2,
                }
            },
        )
    )

    _, result = _visible(value)
    summary = next(
        s for s in result["dast_signals"]["signals"] if s["signal_type"] == "dast-summary"
    )

    assert summary["payload"]["counts"] == {"shell_spawns": 2}


def test_an_install_hook_that_runs_a_missing_file_leaves_insufficient_evidence() -> None:
    value, _ = make_input()
    target = _sast(value, "manifest-missing-hook-target", tier="context", entry_point="manifest")

    label, rules = _final(value, [], label=VerdictLabel.INSUFFICIENT_EVIDENCE)

    assert label is VerdictLabel.SUSPICIOUS
    assert rules == ["INSTALL_HOOK_RUNS_MISSING_FILE_TO_SUSPICIOUS"]
    del target


def test_the_missing_file_rule_leaves_an_established_publisher_and_other_labels_alone() -> None:
    value, _ = make_input()
    _sast(value, "manifest-missing-hook-target", tier="context", entry_point="manifest")
    history = _sast(value, "registry-history", tier="context", entry_point="runtime")
    history.payload.update(established=True, prior_version_count=40, days_since_first_publish=400)
    assert (
        _final(value, [], label=VerdictLabel.INSUFFICIENT_EVIDENCE)[0]
        is not VerdictLabel.SUSPICIOUS
    )

    value, _ = make_input()
    signal = _sast(value, "manifest-missing-hook-target", tier="context", entry_point="manifest")
    assert _final(value, [signal], label=VerdictLabel.BENIGN)[1] == []

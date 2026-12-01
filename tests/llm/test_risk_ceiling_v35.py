"""Policy v35: suspicious risk below the verified floor; sandbox records hidden.

A rule-verified malicious verdict sits at the 0.9 floor. The two numbers come from
different places -- a suspicious one from the model's token likelihood -- and a list sorted
by risk would put suspicious packages above every confirmed one.

The npm sandbox's own canary chmod on /home/node/.aws/credentials must not reach the model;
the verdict rules already ignore it.
"""

from __future__ import annotations

from typing import Any, cast

from hyena_contracts import ProducerInfo, Verdict, VerdictLabel
from hyena_llm.semantic import (
    MODEL_INPUT_VARIANT,
    SUSPICIOUS_RISK_CEILING,
    apply_verified_adjudication_with_records,
    model_input,
)

from tests.llm.test_local import make_input
from tests.llm.test_observed_chains import _dast_signal


def test_the_ceiling_sits_below_the_verified_malicious_floor() -> None:
    assert SUSPICIOUS_RISK_CEILING < 0.9


def _suspicious(value, signal, *, risk: float, probability: float | None) -> Verdict:
    return Verdict(
        artifact_id=value.artifact.artifact_id,
        label=VerdictLabel.SUSPICIOUS,
        risk_score=risk,
        confidence=0.5,
        rationale="synthetic fixture verdict",
        evidence_signal_ids=[signal.signal_id],
        producer=ProducerInfo(name="fixture-model", version="1.0.0"),
        model_name="fixture-model",
        probability_score=probability,
    )


def test_a_model_risk_above_the_ceiling_is_capped_and_recorded() -> None:
    value, signal = make_input()

    final, records = apply_verified_adjudication_with_records(
        value, _suspicious(value, signal, risk=0.97, probability=None)
    )

    assert final.label is VerdictLabel.SUSPICIOUS
    assert final.risk_score == SUSPICIOUS_RISK_CEILING
    assert [r.rule_id for r in records] == ["SUSPICIOUS_RISK_BELOW_VERIFIED_MALICIOUS"]


def test_the_model_likelihood_survives_as_probability_score() -> None:
    value, signal = make_input()

    final, _ = apply_verified_adjudication_with_records(
        value, _suspicious(value, signal, risk=0.4, probability=0.98)
    )

    assert final.risk_score == SUSPICIOUS_RISK_CEILING
    assert final.probability_score == 0.98


def test_a_risk_under_the_ceiling_is_left_alone() -> None:
    value, signal = make_input()

    final, records = apply_verified_adjudication_with_records(
        value, _suspicious(value, signal, risk=0.55, probability=None)
    )

    assert final.risk_score == 0.55
    assert records == []


def _with_dast(value, signals):
    return value.model_copy(
        update={"dast_signals": value.dast_signals.model_copy(update={"signals": signals})}
    )


def test_the_sandbox_canary_chmod_is_not_shown_to_the_model() -> None:
    value, _ = make_input()
    canary = _dast_signal(
        value,
        signal_type="dast.npm.gvisor_strace.chmod_attempt",
        payload={
            "detail": {
                "pid": 4,
                "comm": "chmod",
                "path": "/home/node/.aws/credentials",
                "harness": True,
            }
        },
    )
    package_chmod = _dast_signal(
        value,
        signal_type="dast.npm.gvisor_strace.chmod_attempt",
        payload={"detail": {"pid": 57, "comm": "node", "path": "/tmp/x", "harness": False}},
    )
    value = _with_dast(value, [canary, package_chmod])

    shown = cast(dict[str, Any], model_input(value))
    ids = {signal["signal_id"] for signal in shown["dast_signals"]["signals"]}

    assert str(canary.signal_id) not in ids
    assert str(package_chmod.signal_id) in ids
    assert shown["input_policy"]["omitted_sandbox_baseline_signals"] == 1
    assert shown["input_policy"]["variant"] == MODEL_INPUT_VARIANT

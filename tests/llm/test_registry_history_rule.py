"""REGISTRY_ESTABLISHED_HISTORY_TO_BENIGN: the only path from nothing-found to benign."""

from __future__ import annotations

from uuid import uuid4

from hyena_contracts import (
    Evidence,
    LlmInput,
    ProducerInfo,
    SignalBundle,
    SignalEnvelope,
    SignalSeverity,
    StageOutcome,
    Verdict,
    VerdictLabel,
)
from hyena_llm import apply_verified_adjudication_with_records
from hyena_llm.prompting import visible_signal_ids
from hyena_llm.semantic import ADJUDICATION_POLICY_VERSION, model_input

from tests.llm.test_local import make_input

PRODUCER = ProducerInfo(name="fixture-sast", version="1.0.0")


def _signal(bundle: SignalBundle, signal_type: str, payload: dict[str, object]) -> SignalEnvelope:
    return SignalEnvelope(
        artifact_id=bundle.artifact_id,
        run_id=bundle.run_id,
        producer=PRODUCER,
        signal_type=signal_type,
        severity=SignalSeverity.INFO,
        confidence=1.0,
        evidence=[Evidence(kind="registry-metadata", location="registry-metadata")],
        payload_schema="fixture/v1",
        payload=payload,
    )


def _quiet_input(
    *, established: bool = True, extra_sast: str | None = None
) -> tuple[LlmInput, SignalEnvelope]:
    """A package SAST found nothing in, DAST did not select, with registry history."""

    value, _ = make_input()
    sast = SignalBundle(
        run_id=uuid4(),
        artifact_id=value.artifact.artifact_id,
        producer=PRODUCER,
        outcome=StageOutcome.SUCCEEDED,
    )
    sast.signals.append(_signal(sast, "sast-summary", {"ecosystem": "npm"}))
    history_payload: dict[str, object] = {
        "tier": "context",
        "established": established,
        "prior_version_count": 12,
        "days_since_first_publish": 974.0,
        "policy_version": "hyena-registry-history-v1",
    }
    if established:
        history_payload["polarity"] = "legitimacy"
    history = _signal(sast, "registry-history", history_payload)
    sast.signals.append(history)
    if extra_sast:
        sast.signals.append(_signal(sast, extra_sast, {"tier": "context"}))
    dast = SignalBundle(
        artifact_id=value.artifact.artifact_id,
        producer=ProducerInfo(name="fixture-dast", version="1.0.0"),
        outcome=StageOutcome.SKIPPED,
        error="DAST eligibility skipped: no_eligible_static_evidence",
    )
    return value.model_copy(update={"sast_signals": sast, "dast_signals": dast}), history


def _raw(value: LlmInput, label: VerdictLabel = VerdictLabel.INSUFFICIENT_EVIDENCE) -> Verdict:
    return Verdict(
        artifact_id=value.artifact.artifact_id,
        label=label,
        risk_score=0.2,
        confidence=0.5,
        rationale="No sensitive source, harmful action, or sink is supported.",
        evidence_signal_ids=[],
        producer=ProducerInfo(name="fixture-llm", version="1.0.0"),
        model_name="fixture",
    )


def test_nothing_found_plus_established_history_is_confirmed_benign() -> None:
    value, history = _quiet_input()

    final, records = apply_verified_adjudication_with_records(value, _raw(value))

    assert final.label is VerdictLabel.BENIGN
    assert final.evidence_signal_ids == [history.signal_id]
    assert final.risk_score <= 0.1
    assert [record.rule_id for record in records] == ["REGISTRY_ESTABLISHED_HISTORY_TO_BENIGN"]
    assert records[0].rule_version == ADJUDICATION_POLICY_VERSION


def test_an_unestablished_history_leaves_insufficient_evidence() -> None:
    value, _ = _quiet_input(established=False)

    final, records = apply_verified_adjudication_with_records(value, _raw(value))

    assert final.label is VerdictLabel.INSUFFICIENT_EVIDENCE
    assert records == []


def test_a_suspicion_finding_is_not_answered_by_history() -> None:
    # v22 lets weak context leads through; a signal whose existence is suspicion never.
    value, _ = _quiet_input(extra_sast="typosquat-name")

    final, _ = apply_verified_adjudication_with_records(value, _raw(value))

    assert final.label is VerdictLabel.INSUFFICIENT_EVIDENCE


def test_a_dast_run_with_observations_is_judged_on_them() -> None:
    value, _ = _quiet_input()
    dast = SignalBundle(
        artifact_id=value.artifact.artifact_id,
        producer=ProducerInfo(name="fixture-dast", version="1.0.0"),
        outcome=StageOutcome.SUCCEEDED,
    )
    dast.signals.append(_signal(dast, "dast.npm.process.execve", {"tier": "context"}))
    value = value.model_copy(update={"dast_signals": dast})

    final, _ = apply_verified_adjudication_with_records(value, _raw(value))

    assert final.label is VerdictLabel.INSUFFICIENT_EVIDENCE


def test_a_failed_dast_run_is_not_taken_as_nothing_observed() -> None:
    value, _ = _quiet_input()
    dast = SignalBundle(
        artifact_id=value.artifact.artifact_id,
        producer=ProducerInfo(name="fixture-dast", version="1.0.0"),
        outcome=StageOutcome.FAILED,
        error="sandbox unavailable",
    )
    value = value.model_copy(update={"dast_signals": dast})

    final, _ = apply_verified_adjudication_with_records(value, _raw(value))

    assert final.label is VerdictLabel.INSUFFICIENT_EVIDENCE


def test_the_rule_never_overrides_a_verdict_the_model_committed_to() -> None:
    value, _ = _quiet_input()
    raw = _raw(value, VerdictLabel.SUSPICIOUS)

    final, records = apply_verified_adjudication_with_records(value, raw)

    # Uncited suspicious becomes insufficient_evidence by its own rule, never benign here.
    assert final.label is VerdictLabel.INSUFFICIENT_EVIDENCE
    assert "REGISTRY_ESTABLISHED_HISTORY_TO_BENIGN" not in {r.rule_id for r in records}


def test_the_model_is_never_shown_the_history() -> None:
    value, history = _quiet_input()

    shown = model_input(value)

    assert str(history.signal_id) not in visible_signal_ids(shown)
    assert "registry-history" not in str(shown)

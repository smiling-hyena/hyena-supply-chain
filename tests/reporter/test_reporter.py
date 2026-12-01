from __future__ import annotations

from hyena_contracts import HumanReviewStatus, StageOutcome, VerdictLabel
from hyena_llm import apply_verified_adjudication, decide_raw
from hyena_reporter import build_report

from tests.llm.test_local import make_input


def test_reporter_preserves_raw_final_and_skipped_dast_limitation() -> None:
    value, _ = make_input()
    value.dast_signals.outcome = StageOutcome.SKIPPED
    value.dast_signals.error = "disabled for synthetic test"
    raw = decide_raw(value)
    final = apply_verified_adjudication(value, raw)

    report = build_report(value, raw, final, stage_timings_seconds={"sast": 0.01})

    assert report.raw_llm_verdict.verdict_id == raw.verdict_id
    assert report.final_verdict.verdict_id == final.verdict_id
    assert report.raw_llm_verdict.label is VerdictLabel.INSUFFICIENT_EVIDENCE
    assert report.prompt_version == "stub-v1"
    assert report.policy_version
    assert report.total_processing_seconds == 0.01
    assert report.limitations
    assert report.errors["dast"] == "disabled for synthetic test"
    assert report.human_review_status is HumanReviewStatus.PENDING


def test_reporter_preserves_failed_dast_error() -> None:
    value, _ = make_input()
    value.dast_signals.outcome = StageOutcome.FAILED
    value.dast_signals.error = "offline build dependency unavailable"
    raw = decide_raw(value)
    final = apply_verified_adjudication(value, raw)

    report = build_report(value, raw, final)

    assert "DAST did not complete successfully." in report.limitations
    assert report.errors["dast"] == "offline build dependency unavailable"


def test_reporter_states_what_a_partial_dast_run_did_and_did_not_cover() -> None:
    value, _ = make_input()
    value.dast_signals.outcome = StageOutcome.PARTIAL
    value.dast_signals.error = "npm_install_failed_or_unverified"
    raw = decide_raw(value)
    final = apply_verified_adjudication(value, raw)

    report = build_report(value, raw, final)

    limitation = next(text for text in report.limitations if text.startswith("DAST observed"))
    assert "did not finish every planned step" in limitation
    assert "DAST did not complete successfully." not in report.limitations
    assert report.errors["dast"] == "npm_install_failed_or_unverified"

"""Build a single evidence-preserving report for downstream presentation."""

from __future__ import annotations

from collections.abc import Mapping

from hyena_contracts import (
    AdjudicationRecord,
    AnalysisReport,
    HumanReviewStatus,
    LlmInput,
    StageOutcome,
    Verdict,
    VerdictLabel,
)


def build_report(
    value: LlmInput,
    raw_llm_verdict: Verdict,
    final_verdict: Verdict,
    *,
    stage_timings_seconds: Mapping[str, float] | None = None,
    errors: Mapping[str, str] | None = None,
    adjudication_records: list[AdjudicationRecord] | None = None,
    input_variant: str = "signal-context-v1",
) -> AnalysisReport:
    limitations: list[str] = []
    report_errors = dict(errors or {})
    if value.dast_signals.outcome is StageOutcome.SKIPPED:
        limitations.append("DAST was skipped; no dynamic behavior was observed.")
    elif value.dast_signals.outcome is StageOutcome.PARTIAL:
        limitations.append(
            "DAST observed real behavior but did not finish every planned step; "
            "the observed part is evidence, the unfinished part is not."
        )
    elif value.dast_signals.outcome is not StageOutcome.SUCCEEDED:
        limitations.append("DAST did not complete successfully.")
    if value.dast_signals.error:
        report_errors.setdefault("dast", value.dast_signals.error)
        if "pypi_telemetry_incomplete:" in value.dast_signals.error:
            limitations.append(
                "DAST network observation is incomplete; "
                "zero parsed packets do not mean no traffic."
            )

    review_status = (
        HumanReviewStatus.NOT_REQUIRED
        if final_verdict.label is VerdictLabel.BENIGN
        and value.dast_signals.outcome in {StageOutcome.SUCCEEDED, StageOutcome.SKIPPED}
        else HumanReviewStatus.PENDING
    )
    return AnalysisReport(
        artifact=value.artifact,
        sast_signals=value.sast_signals,
        dast_signals=value.dast_signals,
        raw_llm_verdict=raw_llm_verdict,
        final_verdict=final_verdict,
        adjudication_records=list(adjudication_records or []),
        input_variant=input_variant,
        prompt_version=raw_llm_verdict.prompt_version,
        policy_version=final_verdict.producer.config_hash,
        limitations=limitations,
        stage_timings_seconds=dict(stage_timings_seconds or {}),
        total_processing_seconds=sum((stage_timings_seconds or {}).values()),
        errors=report_errors,
        human_review_status=review_status,
    )

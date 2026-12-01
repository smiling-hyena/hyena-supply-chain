"""Validated stage transitions for the cross-module analysis pipeline."""

from __future__ import annotations

from hyena_contracts import PipelineStage

ALLOWED_TRANSITIONS: dict[PipelineStage, frozenset[PipelineStage]] = {
    PipelineStage.COLLECTED: frozenset({PipelineStage.SAST_PENDING}),
    PipelineStage.SAST_PENDING: frozenset({PipelineStage.SAST_COMPLETE}),
    PipelineStage.SAST_COMPLETE: frozenset({PipelineStage.DAST_PENDING}),
    PipelineStage.DAST_PENDING: frozenset(
        {PipelineStage.DAST_COMPLETE, PipelineStage.DAST_SKIPPED, PipelineStage.DAST_BLOCKED}
    ),
    PipelineStage.DAST_COMPLETE: frozenset({PipelineStage.LLM_PENDING}),
    PipelineStage.DAST_SKIPPED: frozenset({PipelineStage.LLM_PENDING}),
    PipelineStage.DAST_BLOCKED: frozenset({PipelineStage.LLM_PENDING}),
    PipelineStage.LLM_PENDING: frozenset({PipelineStage.LLM_COMPLETE}),
    PipelineStage.LLM_COMPLETE: frozenset({PipelineStage.REPORTED}),
    PipelineStage.REPORTED: frozenset({PipelineStage.HUMAN_REVIEW_PENDING, PipelineStage.COMPLETE}),
    PipelineStage.HUMAN_REVIEW_PENDING: frozenset({PipelineStage.COMPLETE}),
    PipelineStage.COMPLETE: frozenset(),
}


def require_transition(current: PipelineStage, next_stage: PipelineStage) -> PipelineStage:
    """Return the next stage or reject a skipped/ambiguous transition."""

    if next_stage not in ALLOWED_TRANSITIONS[current]:
        raise ValueError(f"invalid pipeline transition: {current.value} -> {next_stage.value}")
    return next_stage

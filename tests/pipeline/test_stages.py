from __future__ import annotations

import pytest
from hyena_contracts import PipelineStage
from hyena_pipeline import require_transition


def test_pipeline_accepts_explicit_dast_skip_path() -> None:
    assert (
        require_transition(PipelineStage.DAST_PENDING, PipelineStage.DAST_SKIPPED)
        is PipelineStage.DAST_SKIPPED
    )


def test_pipeline_accepts_explicit_safety_block_path() -> None:
    assert (
        require_transition(PipelineStage.DAST_PENDING, PipelineStage.DAST_BLOCKED)
        is PipelineStage.DAST_BLOCKED
    )
    assert (
        require_transition(PipelineStage.DAST_BLOCKED, PipelineStage.LLM_PENDING)
        is PipelineStage.LLM_PENDING
    )
    assert (
        require_transition(PipelineStage.DAST_SKIPPED, PipelineStage.LLM_PENDING)
        is PipelineStage.LLM_PENDING
    )


def test_pipeline_rejects_skipping_directly_to_llm() -> None:
    with pytest.raises(ValueError, match="invalid pipeline transition"):
        require_transition(PipelineStage.SAST_COMPLETE, PipelineStage.LLM_PENDING)

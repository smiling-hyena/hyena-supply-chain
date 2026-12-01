"""Public verdict entry point with an opt-in local runtime."""

from hyena_contracts import LlmInput, ProducerInfo, Verdict, VerdictLabel

from hyena_llm.local import LocalLlmClient, LocalLlmConfig
from hyena_llm.semantic import apply_verified_adjudication

PRODUCER = ProducerInfo(name="hyena-llm-stub", version="0.1.0")


def decide(value: LlmInput, config: LocalLlmConfig | None = None) -> Verdict:
    return apply_verified_adjudication(value, decide_raw(value, config))


def decide_raw(value: LlmInput, config: LocalLlmConfig | None = None) -> Verdict:
    """Return the model/stub verdict before verified semantic adjudication."""

    runtime_config = config or LocalLlmConfig.from_env()
    if runtime_config is not None:
        return LocalLlmClient(runtime_config).decide_raw(value)

    return Verdict(
        artifact_id=value.artifact.artifact_id,
        label=VerdictLabel.INSUFFICIENT_EVIDENCE,
        risk_score=0.0,
        confidence=1.0,
        rationale="No local LLM runtime has been configured; this is a deterministic stub verdict.",
        evidence_signal_ids=[],
        producer=PRODUCER,
        model_name="unconfigured-local-model",
        prompt_version="stub-v1",
    )

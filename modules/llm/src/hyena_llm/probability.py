"""Conservative verdict scoring from OpenAI-compatible token likelihoods."""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass

CALIBRATION_VERSION = "verdict-likelihood-v1"
_ALIASES = {
    "benign": "benign",
    "ben": "benign",
    "suspicious": "suspicious",
    "sus": "suspicious",
    "malicious": "malicious",
    "mal": "malicious",
}


@dataclass(frozen=True, slots=True)
class ProbabilityScore:
    score: float | None
    probabilities: dict[str, float]
    method: str
    coverage: float
    fallback_reason: str | None
    calibration_version: str = CALIBRATION_VERSION

    def model_dump(self) -> dict[str, object]:
        return asdict(self)


def _normalized_token(value: object) -> str:
    return str(value or "").strip().strip("\"'").lower().lstrip("▁Ġ")


def score_verdict_logprobs(content: object) -> ProbabilityScore:
    """Score only when all three candidate labels are visible at one token position.

    Multi-token or tokenizer-specific cases fail closed instead of silently assigning
    missing candidates probability zero.
    """

    if not isinstance(content, list):
        return ProbabilityScore(None, {}, "unavailable", 0.0, "missing_logprob_content")
    best: dict[str, float] = {}
    for token_info in content:
        if not isinstance(token_info, dict):
            continue
        alternatives = token_info.get("top_logprobs")
        if not isinstance(alternatives, list):
            continue
        candidates: dict[str, float] = {}
        for alternative in alternatives:
            if not isinstance(alternative, dict):
                continue
            label = _ALIASES.get(_normalized_token(alternative.get("token")))
            logprob = alternative.get("logprob")
            if label and isinstance(logprob, (int, float)) and math.isfinite(float(logprob)):
                candidates[label] = max(candidates.get(label, -math.inf), float(logprob))
        if len(candidates) > len(best):
            best = candidates
        if len(candidates) == 3:
            peak = max(candidates.values())
            weights = {label: math.exp(value - peak) for label, value in candidates.items()}
            total = sum(weights.values())
            probabilities = {label: value / total for label, value in weights.items()}
            score = probabilities["malicious"] + 0.5 * probabilities["suspicious"]
            if not math.isfinite(score) or not 0 <= score <= 1:
                return ProbabilityScore(None, {}, "unavailable", 1.0, "non_finite_score")
            return ProbabilityScore(score, probabilities, "verdict_token_logprobs", 1.0, None)
    coverage = len(best) / 3
    reason = "candidate_tokens_incomplete" if best else "verdict_token_not_found"
    return ProbabilityScore(None, {}, "unavailable", coverage, reason)

"""Trusted-publishing evidence policy for queue-priority demotion."""

from __future__ import annotations

from typing import Any

from hyena_collector.criticality import CriticalityRecord

POLICY_VERSION = "verified-oidc-criticality-v2"
DEFAULT_CRITICALITY_THRESHOLD = 0.55
# Verified provenance proves which CI published a release, not that the CI is the owner's:
# a hijacked workflow in a high-criticality repository (tj-actions, Shai-Hulud) publishes
# with valid OIDC proof. So the demotion only reorders -- 20 points is about ten hours of
# queue aging (queue.AGING_SECONDS_PER_POINT) -- and it is withheld from releases whose own
# metadata shows a takeover-shaped change (TAKEOVER_REASONS).
DEFAULT_DEMOTION = 20
DEFAULT_UNKNOWN_SCORE = 25
DEMOTION_REASON = "trusted_publish_demoted"
TAKEOVER_REASONS = (
    "publisher_changed",
    "maintainer_changed",
    "install_hook_added",
    "install_command_changed",
    "external_dependency_added",
)


def decide(
    evidence: dict[str, Any],
    criticality: CriticalityRecord | None,
    *,
    threshold: float = DEFAULT_CRITICALITY_THRESHOLD,
    demotion: int = DEFAULT_DEMOTION,
) -> dict[str, Any]:
    """Require verified OIDC, registry binding and a high-criticality repository."""

    if not 0 <= threshold <= 1:
        raise ValueError("criticality threshold must be between 0 and 1")
    if not 0 <= demotion <= 100:
        raise ValueError("trusted-publishing demotion must be between 0 and 100")
    result: dict[str, Any] = {
        **evidence,
        "policy_version": POLICY_VERSION,
        "criticality_threshold": threshold,
        "criticality_score": criticality.score if criticality else None,
        "dataset_version": criticality.dataset_version if criticality else None,
        "dataset_sha256": criticality.dataset_sha256 if criticality else None,
        "score_as_of": criticality.score_as_of if criticality else None,
        "collection_decision": "collect",
        "analysis_decision": "analyze",
        "priority_demotion": 0,
    }
    if evidence.get("verification_status") != "verified":
        reason = "oidc_not_verified"
    elif not evidence.get("registry_binding_verified"):
        reason = "registry_binding_not_verified"
    elif not evidence.get("repository_match"):
        reason = "repository_mismatch"
    elif not evidence.get("workflow"):
        reason = "workflow_unavailable"
    elif criticality is None:
        reason = "criticality_unavailable"
    elif criticality.score < threshold:
        reason = "criticality_below_threshold"
    else:
        reason = "verified_oidc_high_criticality"
        result["priority_demotion"] = demotion
    result["decision_reason"] = reason
    return result


def demote(
    score: int | None,
    reasons: tuple[str, ...],
    decision: dict[str, Any],
    *,
    unknown_score: int = DEFAULT_UNKNOWN_SCORE,
) -> tuple[int | None, tuple[str, ...]]:
    points = int(decision.get("priority_demotion") or 0)
    if points <= 0:
        return score, reasons
    if any(reason.split(":", 1)[0] in TAKEOVER_REASONS for reason in reasons):
        return score, reasons
    base = unknown_score if score is None else score
    return max(0, base - points), (*reasons, DEMOTION_REASON)

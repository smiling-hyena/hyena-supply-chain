"""Ecosystem-common behavior severity policy.

One grade must mean the same thing in npm and PyPI output. This module owns
that definition and the rollup rule, so an adapter only has to say which
behaviors it observed and how many times.

Grade meanings:

| grade    | meaning                                              |
|----------|------------------------------------------------------|
| INFO     | an observed fact with no attack rationale            |
| LOW      | a weak lead, never used for a standalone judgment    |
| MEDIUM   | a suspicious behavior needing more execution/review  |
| HIGH     | a concrete attack behavior was observed              |
| CRITICAL | a severe attack behavior was directly confirmed      |

Three rules this module exists to enforce:

1. **No score summation.** A rollup severity is the highest grade any explicit
   rule assigned, never a sum of observations. Two MEDIUM behaviors stay MEDIUM.
2. **Repetition is evidence, not escalation.** The same behavior seen once and
   seen seven times gets the same grade; the count travels in the payload.
3. **Weak leads never promote.** A `SUPPLEMENTAL` behavior cannot reach MEDIUM
   or above, alone or accumulated, and an unverified chain cannot promote at
   all -- it is recorded as evidence instead.

Severity, confidence, review state and final judgment stay separate fields.
`review_required` means a human must look, not that the package is malicious;
a pattern match alone never confirms an attack.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum

from hyena_contracts import SignalSeverity

POLICY_VERSION = "1.0.0"

# Deliberately the only ordering in this module: rollups take a maximum over
# it. There is no numeric weight to add up -- see rule 1 above.
_SEVERITY_RANK = {
    SignalSeverity.INFO: 0,
    SignalSeverity.LOW: 1,
    SignalSeverity.MEDIUM: 2,
    SignalSeverity.HIGH: 3,
    SignalSeverity.CRITICAL: 4,
}


class BehaviorClass(StrEnum):
    """What kind of claim a behavior makes, which fixes its grade."""

    OBSERVATION = "observation"  # INFO
    SUPPLEMENTAL = "supplemental"  # LOW -- circumstantial, never promotes
    SUSPICIOUS = "suspicious"  # MEDIUM
    ATTACK = "attack"  # HIGH
    CONFIRMED_ATTACK = "confirmed_attack"  # CRITICAL


CLASS_SEVERITY = {
    BehaviorClass.OBSERVATION: SignalSeverity.INFO,
    BehaviorClass.SUPPLEMENTAL: SignalSeverity.LOW,
    BehaviorClass.SUSPICIOUS: SignalSeverity.MEDIUM,
    BehaviorClass.ATTACK: SignalSeverity.HIGH,
    BehaviorClass.CONFIRMED_ATTACK: SignalSeverity.CRITICAL,
}


class ReviewStatus(StrEnum):
    NOT_REQUIRED = "not_required"
    REVIEW_REQUIRED = "review_required"


def max_severity(severities: Iterable[SignalSeverity]) -> SignalSeverity:
    return max(severities, key=lambda s: _SEVERITY_RANK[s], default=SignalSeverity.INFO)


@dataclass(frozen=True)
class BehaviorPolicy:
    """The grade, confidence and review state one behavior carries."""

    behavior_class: BehaviorClass
    confidence: float
    review_required: bool = False
    rationale: str = ""

    @property
    def severity(self) -> SignalSeverity:
        return CLASS_SEVERITY[self.behavior_class]


@dataclass(frozen=True)
class ObservedBehavior:
    """One behavior an adapter actually observed, with its own count.

    `verified` is how the "unverified chain" rule is expressed: a correlation
    whose time order and acting process were not both checked, or any lead the
    collector itself calls unproven, is passed with `verified=False`. It then
    stays evidence and never contributes to the rollup severity.
    """

    behavior: str
    policy: BehaviorPolicy
    count: int = 1
    verified: bool = True
    detail: str = ""

    @property
    def observed(self) -> bool:
        return self.count > 0

    def as_payload(self) -> dict:
        return {
            "behavior": self.behavior,
            "count": self.count,
            "severity": self.policy.severity.value,
            "behavior_class": self.policy.behavior_class.value,
            "confidence": self.policy.confidence,
            "review_required": self.policy.review_required,
            "verified": self.verified,
            "rationale": self.policy.rationale,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class Rollup:
    """A package-level severity plus exactly why it is that severity.

    `scored` is always False and is kept on purpose: it tells a consumer that
    used to read a `risk_score` that this grade came from explicit rules, not
    from adding findings up.
    """

    severity: SignalSeverity
    review_status: ReviewStatus
    promoted_by: tuple[str, ...] = ()
    review_reasons: tuple[str, ...] = ()
    unverified_evidence: tuple[str, ...] = ()
    observation_gaps: tuple[str, ...] = ()
    behaviors: tuple[ObservedBehavior, ...] = field(default=(), repr=False)
    policy_version: str = POLICY_VERSION
    scored: bool = False

    def as_payload(self) -> dict:
        return {
            "version": self.policy_version,
            "scored": self.scored,
            "severity": self.severity.value,
            "review_status": self.review_status.value,
            "promoted_by": list(self.promoted_by),
            "review_reasons": list(self.review_reasons),
            "unverified_evidence": list(self.unverified_evidence),
            "observation_gaps": list(self.observation_gaps),
            "behaviors": [b.as_payload() for b in self.behaviors if b.observed],
        }


def roll_up(
    behaviors: Iterable[ObservedBehavior],
    *,
    observation_gaps: Iterable[str] = (),
) -> Rollup:
    """Decide one package-level severity from observed behaviors.

    The severity is the highest grade among behaviors that were observed *and*
    verified. Unverified behaviors and observation gaps are reported, never
    added in. An observation gap (a collector that failed, execution that did
    not complete) forces review: "we saw nothing" and "we could not see" are
    different answers and must not both read as clean.
    """
    observed = [b for b in behaviors if b.observed]
    promoting = [b for b in observed if b.verified]
    severity = max_severity(b.policy.severity for b in promoting)

    promotable = _SEVERITY_RANK[severity] >= _SEVERITY_RANK[SignalSeverity.MEDIUM]
    promoted_by = tuple(
        b.behavior for b in promoting if promotable and b.policy.severity is severity
    )
    review_reasons = tuple(b.behavior for b in observed if b.policy.review_required)
    unverified = tuple(b.behavior for b in observed if not b.verified)
    gaps = tuple(observation_gaps)
    review = ReviewStatus.REVIEW_REQUIRED if review_reasons or gaps else ReviewStatus.NOT_REQUIRED
    return Rollup(
        severity=severity,
        review_status=review,
        promoted_by=promoted_by,
        review_reasons=review_reasons,
        unverified_evidence=unverified,
        observation_gaps=gaps,
        behaviors=tuple(observed),
    )

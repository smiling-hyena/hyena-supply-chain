"""The three rules both ecosystems are asked to obey, tested at the
policy layer so an adapter cannot reintroduce them by accident."""

from __future__ import annotations

from hyena_contracts import SignalSeverity
from hyena_dast.severity_policy import (
    POLICY_VERSION,
    BehaviorClass,
    BehaviorPolicy,
    ObservedBehavior,
    ReviewStatus,
    max_severity,
    roll_up,
)


def _behavior(name: str, behavior_class: BehaviorClass, **kwargs) -> ObservedBehavior:
    policy = BehaviorPolicy(
        behavior_class=behavior_class,
        confidence=kwargs.pop("confidence", 1.0),
        review_required=kwargs.pop("review_required", False),
    )
    return ObservedBehavior(behavior=name, policy=policy, **kwargs)


def test_class_fixes_the_grade():
    assert _behavior("x", BehaviorClass.OBSERVATION).policy.severity is SignalSeverity.INFO
    assert _behavior("x", BehaviorClass.SUPPLEMENTAL).policy.severity is SignalSeverity.LOW
    assert _behavior("x", BehaviorClass.SUSPICIOUS).policy.severity is SignalSeverity.MEDIUM
    assert _behavior("x", BehaviorClass.ATTACK).policy.severity is SignalSeverity.HIGH
    assert _behavior("x", BehaviorClass.CONFIRMED_ATTACK).policy.severity is SignalSeverity.CRITICAL


def test_rollup_takes_a_maximum_never_a_sum():
    rollup = roll_up(
        [
            _behavior("a", BehaviorClass.SUSPICIOUS),
            _behavior("b", BehaviorClass.SUSPICIOUS),
            _behavior("c", BehaviorClass.SUSPICIOUS),
        ]
    )
    assert rollup.severity is SignalSeverity.MEDIUM
    assert rollup.scored is False
    assert rollup.policy_version == POLICY_VERSION


def test_repetition_is_evidence_not_escalation():
    once = roll_up([_behavior("a", BehaviorClass.SUSPICIOUS, count=1)])
    many = roll_up([_behavior("a", BehaviorClass.SUSPICIOUS, count=99)])
    assert once.severity is many.severity is SignalSeverity.MEDIUM
    assert many.behaviors[0].count == 99


def test_weak_leads_never_reach_medium():
    rollup = roll_up([_behavior(f"weak{i}", BehaviorClass.SUPPLEMENTAL, count=5) for i in range(9)])
    assert rollup.severity is SignalSeverity.LOW
    assert rollup.promoted_by == ()


def test_unobserved_behaviors_do_not_count():
    rollup = roll_up([_behavior("a", BehaviorClass.ATTACK, count=0)])
    assert rollup.severity is SignalSeverity.INFO
    assert rollup.as_payload()["behaviors"] == []


def test_unverified_behavior_stays_evidence():
    rollup = roll_up(
        [
            _behavior("chain", BehaviorClass.ATTACK, verified=False),
            _behavior("weak", BehaviorClass.SUPPLEMENTAL),
        ]
    )
    assert rollup.severity is SignalSeverity.LOW
    assert rollup.unverified_evidence == ("chain",)


def test_review_state_is_separate_from_severity():
    rollup = roll_up([_behavior("a", BehaviorClass.SUSPICIOUS, review_required=True)])
    assert rollup.severity is SignalSeverity.MEDIUM
    assert rollup.review_status is ReviewStatus.REVIEW_REQUIRED
    assert rollup.review_reasons == ("a",)


def test_an_observation_gap_forces_review_without_changing_severity():
    """ "We saw nothing" and "we could not see" must not read the same."""
    rollup = roll_up([], observation_gaps=["observability_failed: gvisor_trace"])
    assert rollup.severity is SignalSeverity.INFO
    assert rollup.review_status is ReviewStatus.REVIEW_REQUIRED
    assert rollup.observation_gaps == ("observability_failed: gvisor_trace",)


def test_max_severity_defaults_to_info_on_empty():
    assert max_severity([]) is SignalSeverity.INFO

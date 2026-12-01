"""Evidence-only DAST candidate selection without evaluation-label leakage."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from uuid import UUID

from hyena_contracts import (
    DastEligibilityDecision,
    DastEligibilityStatus,
    SignalBundle,
    SignalSeverity,
    StageOutcome,
)

POLICY_VERSION = "dast-eligibility-v4"
_FORBIDDEN_KEYS = {
    "case_id",
    "dataset_category",
    "ground_truth",
    "malware_label",
    "malware_type",
    "repository_path",
    "sample_id",
    "source_path",
}
_RISK_TIERS = {"credential", "evasion", "exfil", "high_confidence"}
_RISK_HINTS = {"escalate_to_dast", "high_confidence_malicious"}

# Signals that select a package by saying the static view is the wrong place to
# look, rather than by saying the package is dangerous.
#
# `dependency-only-delivery` fires when a package ships almost no code of its own
# and declares dependencies instead: whatever runs is outside the artifact being
# scanned. It carries the CONTEXT tier and LOW severity, which is correct -- as
# evidence of risk it is weak, and raising the tier would make the verdict rules
# read it as a danger sign it is not. But as a reason to run the package it is
# strong, and the two are different questions.
#
# Packages carrying this signal are the ones where the model can suspect exactly what
# nothing could verify for it, so running them is the way to settle the question.
_RISK_SIGNAL_TYPES = {"dependency-only-delivery"}


def _contains_forbidden_identity(value: object) -> bool:
    if isinstance(value, Mapping):
        if any(str(key).casefold() in _FORBIDDEN_KEYS for key in value):
            return True
        return any(_contains_forbidden_identity(item) for item in value.values())
    if isinstance(value, Sequence) and not isinstance(value, str | bytes | bytearray):
        return any(_contains_forbidden_identity(item) for item in value)
    return False


# Signal types that describe *when* code gets to run, and signal types that
# describe *what* it does once it runs. Neither half alone is worth a sandbox
# run: an install hook that only prints, or a spawn inside a build tool nobody
# triggers. Together they are exactly the shape DAST exists to resolve, and no
# single one of them carries HIGH severity today -- which is why many
# samples were skipped while holding lifecycle
# triggers, spawns, eval, and base64 decoding between them.
_TRIGGER_SIGNAL_TYPES = frozenset(
    {
        "install-lifecycle-trigger",
        "install-path-npm-publish",
        "install-script-remote-fetch",
        "py-install-hook",
        "py-install-hook-entrypoint",
        "py-build-command-execution",
    }
)
_ACTION_SIGNAL_TYPES = frozenset(
    {
        "base64-decode",
        "child-process-spawn",
        "eval-dynamic",
        "obfuscated-identifiers",
        "outbound-http-request",
        "py-payload-decoding",
        "py-process-execution",
        "py-requests-post",
        "py-urllib-request",
        "reads-env-vars",
        "reads-homedir",
        "reads-npmrc",
        "shell-substitution-exfil",
    }
)
# This list recognises only a fraction of the signal types SAST emits. Four more
# unclassified types -- reads-system-info, hex-decode, long-base64-literal,
# encoded-payload-execution -- are deliberately left out: running the packages they
# select produced observations that did not change any verdict. Evidence that changes
# nothing is not worth the sandbox time, so they stay out until there is data showing
# otherwise. Name and metadata signals
# (implausible-version, typosquat-name) stay out on principle: they say nothing about
# what a package does when it runs.


def _behavior_combination(signals: SignalBundle) -> tuple[UUID, UUID, list[str]] | None:
    """Return a trigger/action signal pair that justifies a run, when both exist."""

    trigger = next(
        (s for s in signals.signals if s.signal_type in _TRIGGER_SIGNAL_TYPES),
        None,
    )
    action = next(
        (s for s in signals.signals if s.signal_type in _ACTION_SIGNAL_TYPES),
        None,
    )
    if trigger is None or action is None:
        return None
    return (
        trigger.signal_id,
        action.signal_id,
        [
            "execution_trigger_with_risk_action",
            f"trigger:{trigger.signal_type}",
            f"action:{action.signal_type}",
        ],
    )


def _require_probe_reachable_action(signals: SignalBundle) -> tuple[UUID, list[str]] | None:
    """Return a risky action that the npm require probe can reach without an install hook.

    v2 needed a trigger *and* an action, on the reasoning that an action nobody
    triggers is not worth a sandbox run. That reasoning does not hold for npm: the
    runtime loads the package with a require probe after install, so a package whose
    payload sits in module scope or in the main export runs there with no lifecycle
    script involved. Such a package can hold exactly that -- eval, spawn, env reads --
    with no trigger to pair it with.

    npm only. PyPI's runtime imports the module too, but widening there has no evidence
    behind it and is left alone.
    """

    action = next((s for s in signals.signals if s.signal_type in _ACTION_SIGNAL_TYPES), None)
    if action is None:
        return None
    return action.signal_id, ["require_probe_reachable_action", f"action:{action.signal_type}"]


def _install_trigger_alone(signals: SignalBundle) -> tuple[UUID, list[str]] | None:
    """Return an install trigger that is worth running even with no action beside it.

    Requiring something for the trigger to pair with, on the reasoning that "an install
    hook that only prints" is not worth sandbox time, costs verdicts: a package skipped
    for lack of static evidence can end as suspicious or insufficient_evidence, or be
    cleared by the model because neither analyzer had anything to show it.

    The static scan not finding an action is exactly the case where running is
    informative: what the hook does is in the file the scan could not reach, or in a
    dependency, or generated at install time. What the trigger asserts is that
    something *will* run, which is the one precondition a sandbox needs.

    npm only, and only after the require-probe path above declines. The cost is a
    modest number of extra eligible packages. PyPI is left alone -- the same widening
    was rejected there as buying nothing.
    """

    trigger = next((s for s in signals.signals if s.signal_type in _TRIGGER_SIGNAL_TYPES), None)
    if trigger is None:
        return None
    return trigger.signal_id, [
        "install_trigger_without_reachable_action",
        f"trigger:{trigger.signal_type}",
    ]


def select_candidate(
    signals: SignalBundle, *, max_runs: int = 1, ecosystem: str | None = None
) -> DastEligibilityDecision:
    """Select only from SAST evidence; reject bundles contaminated with evaluation identity.

    ``ecosystem`` enables the npm-only require-probe path; omitting it keeps the
    stricter trigger-plus-action behavior for every ecosystem.
    """

    if max_runs <= 0:
        raise ValueError("DAST candidate run limit must be positive")
    if signals.outcome is not StageOutcome.SUCCEEDED:
        return DastEligibilityDecision(
            artifact_id=signals.artifact_id,
            status=DastEligibilityStatus.SKIPPED,
            reason_codes=["sast_not_successful"],
            policy_version=POLICY_VERSION,
        )
    if any(_contains_forbidden_identity(signal.payload) for signal in signals.signals):
        raise ValueError("DAST eligibility input contains forbidden evaluation identity")

    evidence_ids = []
    reasons: set[str] = set()
    for signal in signals.signals:
        payload = signal.payload
        tier = str(payload.get("tier", "")).casefold()
        hint = str(payload.get("verdict_hint", "")).casefold()
        signal_reasons: list[str] = []
        if signal.severity in {SignalSeverity.HIGH, SignalSeverity.CRITICAL}:
            signal_reasons.append("high_severity_static_evidence")
        if tier in _RISK_TIERS:
            signal_reasons.append(f"risk_tier:{tier}")
        if hint in _RISK_HINTS:
            signal_reasons.append(f"sast_hint:{hint}")
        if signal.signal_type in _RISK_SIGNAL_TYPES:
            signal_reasons.append(f"unobservable_statically:{signal.signal_type}")
        if payload.get("complete") is True:
            signal_reasons.append("complete_static_behavior_chain")
        if signal_reasons:
            evidence_ids.append(signal.signal_id)
            reasons.update(signal_reasons)

    if not evidence_ids:
        combination = _behavior_combination(signals)
        if combination is not None:
            trigger_id, action_id, codes = combination
            evidence_ids.extend([trigger_id, action_id])
            reasons.update(codes)

    if not evidence_ids and ecosystem == "npm":
        reachable = _require_probe_reachable_action(signals)
        if reachable is not None:
            action_id, codes = reachable
            evidence_ids.append(action_id)
            reasons.update(codes)

    if not evidence_ids and ecosystem == "npm":
        trigger = _install_trigger_alone(signals)
        if trigger is not None:
            trigger_id, codes = trigger
            evidence_ids.append(trigger_id)
            reasons.update(codes)

    if not evidence_ids:
        return DastEligibilityDecision(
            artifact_id=signals.artifact_id,
            status=DastEligibilityStatus.SKIPPED,
            reason_codes=["no_eligible_static_evidence"],
            policy_version=POLICY_VERSION,
        )
    return DastEligibilityDecision(
        artifact_id=signals.artifact_id,
        status=DastEligibilityStatus.SELECTED,
        reason_codes=sorted(reasons),
        evidence_signal_ids=evidence_ids,
        policy_version=POLICY_VERSION,
        manual_approval_required=True,
        max_runs=max_runs,
    )

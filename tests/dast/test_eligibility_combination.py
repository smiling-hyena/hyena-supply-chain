"""DAST eligibility for packages whose evidence is only strong in combination.

A sample can be skipped as
``no_eligible_static_evidence`` while its SAST bundle holds install-lifecycle
triggers, child-process spawns, eval, and base64 decoding -- each below the
severity/tier bar on its own. A trigger plus a risk action is exactly the question
a sandbox run answers, so that pair now selects.
"""

from __future__ import annotations

from pathlib import Path
from uuid import uuid4

from hyena_contracts import (
    DastEligibilityStatus,
    ProducerInfo,
    SignalBundle,
    SignalEnvelope,
    SignalSeverity,
    StageOutcome,
)
from hyena_dast import select_candidate


def _bundle(*signal_types: str, severity: SignalSeverity = SignalSeverity.LOW) -> SignalBundle:
    artifact_id = uuid4()
    run_id = uuid4()
    producer = ProducerInfo(name="synthetic-sast", version="1")
    return SignalBundle(
        run_id=run_id,
        artifact_id=artifact_id,
        producer=producer,
        outcome=StageOutcome.SUCCEEDED,
        signals=[
            SignalEnvelope(
                artifact_id=artifact_id,
                run_id=run_id,
                producer=producer,
                signal_type=signal_type,
                severity=severity,
                confidence=0.5,
                payload_schema="synthetic/v1",
                payload={"tier": "context"},
            )
            for signal_type in signal_types
        ],
    )


def test_trigger_plus_risk_action_selects_for_dast() -> None:
    decision = select_candidate(_bundle("install-lifecycle-trigger", "child-process-spawn"))

    assert decision.status is DastEligibilityStatus.SELECTED
    assert "execution_trigger_with_risk_action" in decision.reason_codes
    assert "trigger:install-lifecycle-trigger" in decision.reason_codes
    assert "action:child-process-spawn" in decision.reason_codes
    assert len(decision.evidence_signal_ids) == 2


def test_trigger_alone_is_still_skipped() -> None:
    decision = select_candidate(_bundle("install-lifecycle-trigger"))

    assert decision.status is DastEligibilityStatus.SKIPPED
    assert decision.reason_codes == ["no_eligible_static_evidence"]


def test_risk_action_alone_is_still_skipped_without_an_ecosystem() -> None:
    decision = select_candidate(_bundle("base64-decode", "reads-env-vars"))

    assert decision.status is DastEligibilityStatus.SKIPPED
    assert decision.reason_codes == ["no_eligible_static_evidence"]


def test_risk_action_alone_selects_for_npm_because_the_require_probe_reaches_it() -> None:
    # A package can hold eval, spawn
    # or env reads with no lifecycle trigger to pair them with. The npm runtime loads
    # the package with a require probe, so module-scope payloads run there anyway.
    decision = select_candidate(_bundle("eval-dynamic", "reads-env-vars"), ecosystem="npm")

    assert decision.status is DastEligibilityStatus.SELECTED
    assert "require_probe_reachable_action" in decision.reason_codes


def test_risk_action_alone_is_still_skipped_for_pypi() -> None:
    # Widening there has no evidence behind it.
    decision = select_candidate(_bundle("py-payload-decoding"), ecosystem="pypi")

    assert decision.status is DastEligibilityStatus.SKIPPED
    assert decision.reason_codes == ["no_eligible_static_evidence"]


def test_npm_with_no_risky_signal_at_all_is_still_skipped() -> None:
    decision = select_candidate(_bundle("typosquat-name"), ecosystem="npm")

    assert decision.status is DastEligibilityStatus.SKIPPED
    assert decision.reason_codes == ["no_eligible_static_evidence"]


def test_signals_outside_the_action_list_do_not_pair_with_a_trigger() -> None:
    # Extending the list with these does not change verdicts. They stay
    # out until data says otherwise -- see the note in eligibility.py.
    for unlisted in ("reads-system-info", "hex-decode", "long-base64-literal"):
        decision = select_candidate(_bundle("install-lifecycle-trigger", unlisted))
        assert decision.status is DastEligibilityStatus.SKIPPED, unlisted


def test_name_only_signals_are_never_actions() -> None:
    # A name is not a behavior. These must not make a package eligible on their own,
    # nor pair with a trigger to make one.
    for name_signal in ("typosquat-name", "implausible-version"):
        paired = select_candidate(_bundle("install-lifecycle-trigger", name_signal))
        assert paired.status is DastEligibilityStatus.SKIPPED, name_signal
        alone = select_candidate(_bundle(name_signal), ecosystem="npm")
        assert alone.status is DastEligibilityStatus.SKIPPED, name_signal


def test_high_severity_evidence_still_wins_without_the_combination() -> None:
    decision = select_candidate(
        _bundle("reads-env-vars", severity=SignalSeverity.HIGH),
    )

    assert decision.status is DastEligibilityStatus.SELECTED
    assert decision.reason_codes == ["high_severity_static_evidence"]


def test_an_install_trigger_alone_selects_an_npm_package() -> None:
    """Packages that carry an install trigger and nothing the
    static scan could pair it with would otherwise be skipped, ending as suspicious,
    insufficient_evidence, or a false negative. A trigger asserts that something will run, which is
    the one precondition a sandbox needs.
    """

    bundle = _bundle("install-lifecycle-trigger", severity=SignalSeverity.MEDIUM)

    decision = select_candidate(bundle, ecosystem="npm")

    assert decision.status is DastEligibilityStatus.SELECTED
    assert "install_trigger_without_reachable_action" in decision.reason_codes


def test_an_install_trigger_alone_does_not_select_a_pypi_package() -> None:
    # npm only: the same widening was tried for PyPI and rejected there.
    bundle = _bundle("py-install-hook", severity=SignalSeverity.MEDIUM)

    decision = select_candidate(bundle, ecosystem="pypi")

    assert decision.status is DastEligibilityStatus.SKIPPED
    assert decision.reason_codes == ["no_eligible_static_evidence"]


def test_a_package_with_neither_trigger_nor_action_is_still_skipped() -> None:
    # Packages with no signal at all stay skipped; nothing here changes that.
    bundle = _bundle("implausible-version")

    decision = select_candidate(bundle, ecosystem="npm")

    assert decision.status is DastEligibilityStatus.SKIPPED


def test_dependency_only_delivery_selects_because_the_static_view_is_the_wrong_place() -> None:
    """A package with no code of its own is selected on that fact alone.

    ``dependency-only-delivery`` fires when almost nothing ships in the artifact
    and the dependencies carry whatever runs. It stays CONTEXT/LOW because as
    evidence of danger it is weak -- but as a reason to run the package it is
    strong.
    """

    decision = select_candidate(_bundle("dependency-only-delivery"), ecosystem="npm")

    assert decision.status is DastEligibilityStatus.SELECTED
    assert "unobservable_statically:dependency-only-delivery" in decision.reason_codes
    assert decision.evidence_signal_ids


def test_dependency_only_delivery_selects_for_pypi_too() -> None:
    """Nothing about an empty artifact is npm-specific.

    The require-probe path below is npm-only because it depends on npm's own
    module resolution; this one depends on the package shipping no code, which
    reads the same in either ecosystem.
    """

    decision = select_candidate(_bundle("dependency-only-delivery"), ecosystem="pypi")

    assert decision.status is DastEligibilityStatus.SELECTED


def test_an_ordinary_context_signal_still_does_not_select() -> None:
    """The selection is on the one signal type, not on CONTEXT tier at large.

    Widening it to every context-tier signal would put most of the corpus in the
    sandbox: that tier is what nearly every package carries.
    """

    decision = select_candidate(_bundle("py-sys-platform-branch"), ecosystem="pypi")

    assert decision.status is DastEligibilityStatus.SKIPPED


def test_every_selecting_signal_type_is_one_sast_actually_emits() -> None:
    """The two sides of this rule live in different modules and must not drift.

    Selection here is keyed on a signal type string. If SAST renames or drops one,
    nothing fails at import time -- the gate just silently stops selecting, and
    the only way to notice is a run that quietly loses those packages.
    """

    from hyena_dast.eligibility import _RISK_SIGNAL_TYPES

    analyzer = (
        Path(__file__).resolve().parents[2] / "modules/sast/src/hyena_sast/analyzer.py"
    ).read_text(encoding="utf-8")
    for signal_type in _RISK_SIGNAL_TYPES:
        assert f'flag_id="{signal_type}"' in analyzer, (
            f"eligibility selects on {signal_type}, which SAST no longer emits"
        )

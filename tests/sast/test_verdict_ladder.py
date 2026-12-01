from __future__ import annotations

import itertools

import pytest
from hyena_contracts import SignalSeverity
from hyena_sast.analyzer import NpmFinding, decide_verdict
from hyena_sast.npm_patterns import SignalTier as T

CONFIRMED = "high_confidence_malicious"


def finding(flag: str, tier: T, entry: str) -> NpmFinding:
    return NpmFinding(
        flag_id=flag,
        tier=tier,
        severity=SignalSeverity.LOW,
        confidence=0.8,
        description="",
        location="fixture.js",
        line=1,
        snippet="",
        entry_point=entry,
    )


AGENT = finding("claude-agent-config-injection", T.HIGH_CONFIDENCE, "postinstall")
CRED_INSTALL = finding("env-dump", T.CREDENTIAL, "postinstall")
EXFIL_INSTALL = finding("webhook-bin", T.EXFIL, "postinstall")


def test_agent_config_with_credential_and_exfil_elsewhere_is_not_confirmed():
    findings = [
        AGENT,
        finding("env-dump", T.CREDENTIAL, "runtime"),
        finding("webhook-bin", T.EXFIL, "broad"),
    ]
    assert decide_verdict(findings, [], credential_flow_in_install=False) == "escalate_to_dast"


def test_agent_config_does_not_borrow_install_context_for_another_signal():
    findings = [AGENT, finding("reverse-shell", T.HIGH_CONFIDENCE, "broad")]
    assert decide_verdict(findings, []) == "escalate_to_dast"


def test_agent_config_with_install_credential_exfil_and_flow_is_confirmed():
    findings = [AGENT, CRED_INSTALL, EXFIL_INSTALL]
    assert decide_verdict(findings, [], credential_flow_in_install=True) == CONFIRMED
    assert decide_verdict(findings, [], credential_flow_in_install=False) == "escalate_to_dast"


def test_non_agent_high_confidence_in_install_is_confirmed():
    findings = [finding("reverse-shell", T.HIGH_CONFIDENCE, "postinstall")]
    assert decide_verdict(findings, []) == CONFIRMED


def test_unrelated_runtime_signal_does_not_cancel_confirmed_exfiltration():
    base = [CRED_INSTALL, EXFIL_INSTALL]
    assert decide_verdict(base, [], credential_flow_in_install=True) == CONFIRMED
    extra = finding("reverse-shell", T.HIGH_CONFIDENCE, "runtime")
    assert decide_verdict(base + [extra], [], credential_flow_in_install=True) == CONFIRMED


EXTRA = [
    finding("reverse-shell", T.HIGH_CONFIDENCE, "runtime"),
    finding("reverse-shell", T.HIGH_CONFIDENCE, "broad"),
    finding("claude-agent-config-injection", T.HIGH_CONFIDENCE, "broad"),
    finding("session-start-hook", T.HIGH_CONFIDENCE, "postinstall"),
    finding("env-dump", T.CREDENTIAL, "runtime"),
    finding("webhook-bin", T.EXFIL, "broad"),
    finding("base64-decode", T.EVASION, "runtime"),
    finding("reads-env-vars", T.CONTEXT, "postinstall"),
]

CONFIRMING = [
    ([finding("reverse-shell", T.HIGH_CONFIDENCE, "postinstall")], False),
    ([CRED_INSTALL, EXFIL_INSTALL], True),
    ([AGENT, CRED_INSTALL, EXFIL_INSTALL], True),
]


@pytest.mark.parametrize(("base", "flow"), CONFIRMING)
def test_adding_evidence_never_cancels_a_confirmation(base, flow):
    assert decide_verdict(base, [], credential_flow_in_install=flow) == CONFIRMED
    for size in (1, 2):
        for extra in itertools.combinations(EXTRA, size):
            findings = base + list(extra)
            assert decide_verdict(findings, [], credential_flow_in_install=flow) == CONFIRMED, extra

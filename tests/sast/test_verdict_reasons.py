from __future__ import annotations

import inspect
from dataclasses import replace

import pytest
from hyena_contracts import SignalSeverity
from hyena_sast.analyzer import (
    VERDICT_GATES,
    NpmFinding,
    SastReport,
    decide_verdict,
    verdict_reasons,
)
from hyena_sast.npm_patterns import SignalTier as T

CONFIRMED = "high_confidence_malicious"
ESCALATE = "escalate_to_dast"


def finding(flag: str, tier: T, entry: str | None, mitre: tuple[str, ...] = ()) -> NpmFinding:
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
        mitre=mitre,
    )


# Rule name -> (minimum input that triggers the rule, verdict argument)
CASES: dict[str, tuple[list[NpmFinding], dict]] = {
    "confirmed-high-confidence": (
        [finding("reverse-shell", T.HIGH_CONFIDENCE, "postinstall")],
        {},
    ),
    "confirmed-credential-exfiltration": (
        [
            finding("env-dump", T.CREDENTIAL, "postinstall"),
            finding("webhook-bin", T.EXFIL, "postinstall"),
        ],
        {"credential_flow_in_install": True},
    ),
    "confirmed-credential-flow-to-decoded-destination": (
        [],
        {
            "credential_flow_in_install": True,
            "decoded_destination_flow_in_install": True,
        },
    ),
    "tier-high-confidence": ([finding("reverse-shell", T.HIGH_CONFIDENCE, "broad")], {}),
    "tier-exfil": ([finding("webhook-bin", T.EXFIL, "runtime")], {}),
    "tier-evasion": ([finding("obfuscated-identifiers", T.EVASION, "broad")], {}),
    "credential-in-install": ([finding("env-dump", T.CREDENTIAL, "postinstall")], {}),
    "attack-phase-chain": (
        [
            finding("child-process-spawn", T.CONTEXT, "postinstall", ("T1059",)),
            finding("reads-env-vars", T.CONTEXT, "postinstall", ("T1082",)),
        ],
        {},
    ),
    "solo-context-flag": ([finding("ip-dependency-spec", T.CONTEXT, "dependencies")], {}),
    "shell-tcp-connect-in-install": (
        [finding("shell-tcp-connect", T.CONTEXT, "postinstall")],
        {},
    ),
    "context-combo": (
        [
            finding("eval-dynamic", T.CONTEXT, "broad"),
            finding("reads-system-info", T.CONTEXT, "broad"),
        ],
        {},
    ),
    "missing-hook-target": ([], {"missing_hook_target": True}),
    "hook-runs-bundled-binary": ([], {"hook_runs_bundled_binary": True}),
    "version-outlier": ([], {"version_outlier": True}),
    "shell-package": ([], {"shell_package": True}),
    "scan-skipped": ([], {"skipped": [{"path": "big.js", "reason": "read-failed"}]}),
    "evidence-score": (
        [
            finding("reads-env-vars", T.CONTEXT, "runtime"),
            finding("child-process-spawn", T.CONTEXT, "runtime"),
        ],
        {},
    ),
}


def _call(function, findings, facts):
    facts = dict(facts)
    skipped = facts.pop("skipped", [])
    return function(findings, skipped, **facts)


def test_every_gate_in_the_table_has_a_case():
    assert [gate.name for gate in VERDICT_GATES] == list(CASES)


@pytest.mark.parametrize("name", list(CASES))
def test_gate_is_reported_when_it_fires(name):
    findings, facts = CASES[name]
    assert name in _call(verdict_reasons, findings, facts)


@pytest.mark.parametrize("name", list(CASES))
def test_verdict_is_that_of_the_first_reported_gate(name):
    findings, facts = CASES[name]
    reasons = _call(verdict_reasons, findings, facts)
    by_name = {gate.name: gate.verdict for gate in VERDICT_GATES}
    assert _call(decide_verdict, findings, facts) == by_name[reasons[0]]


def test_confirming_gates_come_before_escalating_gates():
    verdicts = [gate.verdict for gate in VERDICT_GATES]
    assert verdicts == sorted(verdicts, key=lambda verdict: verdict != CONFIRMED)
    assert len({gate.name for gate in VERDICT_GATES}) == len(VERDICT_GATES)


def test_no_gate_means_benign_and_no_reasons():
    findings = [finding("reads-env-vars", T.CONTEXT, "runtime")]
    assert verdict_reasons(findings, []) == []
    assert decide_verdict(findings, []) == "benign"


def test_all_supporting_gates_are_reported_not_only_the_first():
    findings, _ = CASES["confirmed-high-confidence"]
    assert verdict_reasons(findings, []) == [
        "confirmed-high-confidence",
        "tier-high-confidence",
        "evidence-score",
    ]
    assert decide_verdict(findings, []) == CONFIRMED


def test_score_gate_alone_is_the_only_reason_for_two_runtime_context_signals():
    findings, _ = CASES["evidence-score"]
    assert verdict_reasons(findings, []) == ["evidence-score"]
    assert decide_verdict(findings, []) == ESCALATE


def test_report_exposes_reasons_for_its_own_verdict():
    report = SastReport(package_id="npm:fixture@1.0.0", name="fixture", version="1.0.0")
    assert report.verdict == "benign"
    assert report.verdict_reasons == []

    report.version_outlier = True
    report.findings.append(finding("webhook-bin", T.EXFIL, "runtime"))
    assert report.verdict == ESCALATE
    assert report.verdict_reasons == ["tier-exfil", "version-outlier", "evidence-score"]


def test_unscored_findings_do_not_produce_reasons():
    report = SastReport(package_id="npm:fixture@1.0.0", name="fixture", version="1.0.0")
    report.findings.append(replace(finding("webhook-bin", T.EXFIL, "runtime"), scored=False))
    assert report.verdict_reasons == []


def test_reasons_take_the_same_arguments_as_the_verdict():
    assert inspect.signature(verdict_reasons) == inspect.signature(decide_verdict).replace(
        return_annotation=inspect.signature(verdict_reasons).return_annotation
    )
    keyword_params = [
        name
        for name, param in inspect.signature(verdict_reasons).parameters.items()
        if param.kind is inspect.Parameter.KEYWORD_ONLY
    ]
    getter = SastReport.verdict_reasons.fget
    assert getter is not None
    source = inspect.getsource(getter)
    assert [name for name in keyword_params if f"{name}=self.{name}" not in source] == []

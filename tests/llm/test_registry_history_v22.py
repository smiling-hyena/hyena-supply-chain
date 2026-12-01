"""Policy v22: an established history answers weak leads and the sandbox's own records.

Reports with an established history can be stopped only by a context-tier low-severity lead,
and every npm package that runs in the sandbox carries the harness's records, so none could
pass.
"""

from __future__ import annotations

from typing import Any

import pytest
from hyena_contracts import (
    ProducerInfo,
    SignalBundle,
    SignalSeverity,
    StageOutcome,
    VerdictLabel,
)
from hyena_llm import apply_verified_adjudication_with_records

from tests.llm.test_registry_history_rule import _quiet_input, _raw, _signal

RULE = "REGISTRY_ESTABLISHED_HISTORY_TO_BENIGN"


def _with_lead(
    signal_type: str,
    *,
    tier: str = "context",
    severity: SignalSeverity = SignalSeverity.LOW,
    excerpt_payload: dict[str, Any] | None = None,
):
    value, _ = _quiet_input()
    lead = _signal(value.sast_signals, signal_type, {"tier": tier, **(excerpt_payload or {})})
    lead.severity = severity
    value.sast_signals.signals.append(lead)
    return value


def _label(value) -> VerdictLabel:
    final, _ = apply_verified_adjudication_with_records(value, _raw(value))
    return final.label


def test_a_weak_context_lead_is_answered_by_an_established_history() -> None:
    value = _with_lead("child-process-spawn", excerpt_payload={"description": "spawn a helper"})

    final, records = apply_verified_adjudication_with_records(value, _raw(value))

    assert final.label is VerdictLabel.BENIGN
    assert [record.rule_id for record in records] == [RULE]


@pytest.mark.parametrize(
    ("signal_type", "tier", "severity"),
    [
        ("reads-npmrc", "credential", SignalSeverity.LOW),
        ("child-process-spawn", "context", SignalSeverity.MEDIUM),
        ("telegram-exfil", "exfil", SignalSeverity.CRITICAL),
        ("sast-scan-time-budget-exceeded", "context", SignalSeverity.INFO),
        ("sast-scan-empty-scope", "context", SignalSeverity.INFO),
    ],
)
def test_a_stronger_lead_or_a_scan_limit_still_stops_it(
    signal_type: str, tier: str, severity: SignalSeverity
) -> None:
    assert _label(_with_lead(signal_type, tier=tier, severity=severity)) is (
        VerdictLabel.INSUFFICIENT_EVIDENCE
    )


def test_a_suspicion_polarity_lead_still_stops_it() -> None:
    value = _with_lead("implausible-version", excerpt_payload={"polarity": "suspicion"})

    assert _label(value) is VerdictLabel.INSUFFICIENT_EVIDENCE


def test_a_sensitive_source_together_with_a_network_sink_still_stops_it() -> None:
    value = _with_lead("reads-env-vars", excerpt_payload={"description": "reads process.env"})
    sink = _signal(
        value.sast_signals, "outbound-http-request", {"tier": "context", "description": "fetch("}
    )
    sink.severity = SignalSeverity.LOW
    value.sast_signals.signals.append(sink)

    assert _label(value) is VerdictLabel.INSUFFICIENT_EVIDENCE


def _dast(value, outcome: StageOutcome, details: list[tuple[str, dict[str, Any]]]):
    dast = SignalBundle(
        artifact_id=value.artifact.artifact_id,
        producer=ProducerInfo(name="fixture-dast", version="1.0.0"),
        outcome=outcome,
        error=None if outcome is StageOutcome.SUCCEEDED else "fixture: incomplete",
    )
    dast.signals.append(_signal(dast, "dast-summary", {"ecosystem": "npm"}))
    for signal_type, detail in details:
        dast.signals.append(_signal(dast, signal_type, {"ecosystem": "npm", "detail": detail}))
    return value.model_copy(update={"dast_signals": dast})


HARNESS = [
    ("dast.npm.process.execve", {"pid": 2, "ppid": 1, "argv": ["touch", "/tmp/.dast-start"]}),
    ("dast.npm.process.execve", {"pid": 1, "ppid": 0, "argv": ["sleep", "300"]}),
    ("dast.npm.gvisor_strace.long_sleep_request", {"harness": "True"}),
    ("dast.npm.env.get", {"caller_file": "/instrument/require-probe.js", "key": "DAST_APP_ROOT"}),
]


def test_a_sandbox_run_that_recorded_only_its_harness_counts_as_nothing_observed() -> None:
    value, _ = _quiet_input()

    assert _label(_dast(value, StageOutcome.SUCCEEDED, HARNESS)) is VerdictLabel.BENIGN


def test_a_sandbox_run_that_saw_the_package_act_is_judged_on_it() -> None:
    value, _ = _quiet_input()
    acted = [*HARNESS, ("dast.npm.network.sinkholed_request", {"path": "/collect"})]

    assert _label(_dast(value, StageOutcome.SUCCEEDED, acted)) is VerdictLabel.INSUFFICIENT_EVIDENCE


def test_an_incomplete_sandbox_run_is_not_taken_as_nothing_observed() -> None:
    value, _ = _quiet_input()

    assert _label(_dast(value, StageOutcome.PARTIAL, HARNESS)) is VerdictLabel.INSUFFICIENT_EVIDENCE

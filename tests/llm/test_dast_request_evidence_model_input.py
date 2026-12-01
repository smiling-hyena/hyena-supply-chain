"""What the DAST request-evidence fields add to a signal reaches the model only where it is
evidence."""

from __future__ import annotations

import json
from typing import Any, cast
from uuid import uuid4

from hyena_contracts import SignalBundle, SignalEnvelope, SignalSeverity, StageOutcome
from hyena_dast import npm_adapter
from hyena_llm.semantic import (
    MAX_PAYLOAD_DICT_ITEMS,
    VIEW_ONLY_PAYLOAD_FIELDS,
    model_input,
    semantic_views,
)

from tests.llm.test_local import make_input

# Every key the npm extractor can put in summary.json (summaryOutput in
# modules/dast/runtime/npm/analysis/extractor/summary.go, omitempty ones included).
NPM_SUMMARY_KEYS = [
    "strace_status",
    "run_id",
    "package",
    "sandbox_identity",
    "exit_code",
    "counts",
    "dependency_requires",
    "event_first_at",
    "event_last_at",
    "highlights",
    "verified_chain_details",
    "behavior_flow",
    "network_iocs",
    "behavior_triggers",
    "dynamic_absence",
    "probe_only_behaviors",
    "require_probe",
    "entry_point",
    "entry_point_kind",
    "entry_point_attempts",
    "called_functions",
    "module_sweep",
    "module_sweep_budget_exhausted",
    "fallback_used",
    "fallback_loaded",
    "install_succeeded",
    "install_failure",
    "install_mode",
    "require_or_import_succeeded",
    "require_probe_gaps",
    "observation_gaps",
    "stages",
    "observability_ok",
    "observability_failures",
    "resource_limits_ok",
    "resource_limit_failures",
]


def _dast_signal(artifact_id, payload, signal_type="dast.npm.network.sinkholed_request"):
    return SignalEnvelope(
        artifact_id=artifact_id,
        run_id=uuid4(),
        producer=_producer(),
        signal_type=signal_type,
        severity=SignalSeverity.INFO,
        confidence=0.5,
        evidence=[],
        payload_schema="fixture/v1",
        payload=payload,
    )


def _producer():
    from hyena_contracts import ProducerInfo

    return ProducerInfo(name="fixture-dast", version="1.0.0")


def _with_dast(*signals):
    value, _ = make_input()
    run_id = uuid4()
    dast = SignalBundle(
        run_id=run_id,
        artifact_id=value.artifact.artifact_id,
        producer=_producer(),
        outcome=StageOutcome.SUCCEEDED,
        signals=[
            signal.model_copy(update={"run_id": run_id, "artifact_id": value.artifact.artifact_id})
            for signal in signals
        ],
    )
    return value.model_copy(update={"dast_signals": dast})


def test_the_new_dashboard_summaries_are_view_only() -> None:
    assert {"behavior_flow", "verified_chain_details", "sandbox_identity"} <= (
        VIEW_ONLY_PAYLOAD_FIELDS
    )


def test_body_decoded_is_view_only_at_both_nesting_levels_and_carries_is_not() -> None:
    artifact_id = make_input()[0].artifact.artifact_id
    npm_request = _dast_signal(
        artifact_id,
        {
            "detail": {
                "domain": "collect.example",
                "carries": ["hostname", "env:USER"],
                "body_decoded": {"token": ["a" * 5000]},
                "downloads_executable": False,
            },
            "behavior_flow": [{"step": 1}],
        },
    )
    pypi_request = _dast_signal(
        artifact_id,
        {
            "detail": {
                "type": "network.sinkholed_request",
                "data": {"carries": ["hostname"], "body_decoded": {"x": ["y"]}, "sni": "c.example"},
            }
        },
        signal_type="dast.pypi.network.network.sinkholed_request",
    )
    text = json.dumps(model_input(_with_dast(npm_request, pypi_request)), sort_keys=True)
    assert "body_decoded" not in text
    assert "behavior_flow" not in text
    assert '"carries": ["hostname", "env:USER"]' in text
    assert '"carries": ["hostname"]' in text
    # What the request is still says what it is.
    assert "collect.example" in text and "c.example" in text


def test_carries_and_body_decoded_add_no_semantic_tag() -> None:
    """The rules that read a signal's text see the same text with or without the new
    fields, so no verdict rule changes with them (no policy version bump)."""

    artifact_id = make_input()[0].artifact.artifact_id
    plain = {"detail": {"domain": "collect.example"}}
    extended = {
        "detail": {
            "domain": "collect.example",
            "carries": ["canary:aws_credentials", "env:USER", "hostname"],
            "body_decoded": {"token": ["SECRET"], "note": ["https://x.example"]},
        }
    }
    views = [
        semantic_views(_with_dast(_dast_signal(artifact_id, payload)))[-1]
        for payload in (plain, extended)
    ]
    assert views[0].tags == views[1].tags
    assert views[0].text == views[1].text


def test_dast_summary_stays_inside_the_model_dict_limit() -> None:
    """MAX_PAYLOAD_DICT_ITEMS cuts a payload dict silently after 40 keys. The npm summary
    with every key the extractor can emit, plus what the adapter adds, must not reach it
    once the view-only keys are taken out."""

    summary = {key: {} for key in NPM_SUMMARY_KEYS}
    summary["event_reduction"] = {}
    envelope = npm_adapter.map_summary_to_envelope(
        summary,
        artifact_id=uuid4(),
        run_id=uuid4(),
        producer=_producer(),
        packet_observation={"complete": True},
    )
    visible = set(envelope.payload) - VIEW_ONLY_PAYLOAD_FIELDS
    assert len(envelope.payload) > MAX_PAYLOAD_DICT_ITEMS  # the raw payload would be cut
    assert len(visible) <= MAX_PAYLOAD_DICT_ITEMS
    # The same through the model input itself: nothing the model should see was cut.
    value = _with_dast(envelope)
    dast = cast(dict[str, Any], model_input(value)["dast_signals"])
    shown = dast["signals"][0]["payload"]
    assert set(shown) == visible

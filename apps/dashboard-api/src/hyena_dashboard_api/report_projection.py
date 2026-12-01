"""Read report fields used by summary rows without retaining evidence snapshots."""

from __future__ import annotations

import gzip
import io
from collections.abc import Iterator
from decimal import Decimal
from pathlib import Path
from typing import Any
from uuid import UUID

import ijson
from hyena_contracts import AnalysisReport, SignalBundle, SignalEnvelope
from hyena_contracts.observations import compact_summary_dast

# `phase`, `owner` and `severity_policy` feed `review_priority` (the probe phase, whom the
# extractor attributed a record to, and the sandbox summary's grade). Without them the
# dashboard rows read the summary grade as missing and could not
# tell the package's records from the harness's.
_PAYLOAD_FIELDS = frozenset(
    {
        "verdict_hint",
        "detail",
        "tier",
        "entry_point",
        "established",
        "phase",
        "owner",
        "severity_policy",
    }
)


def _overview_keep(path: tuple[str, ...]) -> bool:
    head = path[0] if path else ""
    if head not in {
        "report_id",
        "created_at",
        "artifact",
        "raw_llm_verdict",
        "final_verdict",
        "sast_signals",
        "dast_signals",
        "limitations",
        "errors",
        "policy_version",
        "prompt_version",
        "human_review_status",
        "human_review_outcome",
        "total_processing_seconds",
        "stage_timings_seconds",
    }:
        return False
    if path[:2] == ("artifact", "metadata") and len(path) > 2:
        return path[2] in {"dashboard_sample", "registry_available", "package_context"}
    if head in {"sast_signals", "dast_signals"} and len(path) > 1:
        return path[1] in {"producer", "outcome", "error"}
    if head in {"raw_llm_verdict", "final_verdict"} and len(path) > 1:
        return path[1] in {
            "label",
            "risk_score",
            "confidence",
            "rationale",
            "created_at",
            "model_name",
            "model_revision",
            "prompt_version",
        }
    return True


def _keep(path: tuple[str, ...]) -> bool:
    if path[:2] == ("artifact", "metadata") and len(path) > 2:
        return path[2] == "dashboard_sample"
    if (
        len(path) > 4
        and path[0] in {"sast_signals", "dast_signals"}
        and path[1:4] == ("signals", "item", "payload")
    ):
        return path[4] in _PAYLOAD_FIELDS
    return True


def _skip(events: Iterator[tuple[str, Any]], event: str) -> None:
    depth = int(event in {"start_map", "start_array"})
    while depth:
        next_event, _ = next(events)
        depth += (next_event in {"start_map", "start_array"}) - (
            next_event in {"end_map", "end_array"}
        )


def _value(
    events: Iterator[tuple[str, Any]],
    event: str,
    value: Any,
    path: tuple[str, ...],
    state: dict[str, Any],
) -> Any:
    if state.get("overview"):
        state["nodes"] = state.get("nodes", 0) + 1
        if state["nodes"] > 16384 or state["characters"] > 256 * 1024:
            raise ValueError("report overview exceeds its display budget")
    if event == "start_map":
        result = {}
        while True:
            event, key = next(events)
            if event == "end_map":
                return result
            if event != "map_key":
                raise ValueError("invalid report object")
            if state.get("overview"):
                state["characters"] += len(key)
            event, value = next(events)
            child = (*path, key)
            if _overview_keep(child) if state.get("overview") else _keep(child):
                result[key] = _value(events, event, value, child, state)
            else:
                _skip(events, event)
    if event == "start_array":
        if path == ("dast_signals", "signals"):

            def signals():
                while True:
                    event, value = next(events)
                    if event == "end_array":
                        return
                    raw = _value(events, event, value, (*path, "item"), state)
                    signal = SignalEnvelope.model_validate(raw)
                    state["ids"].add(signal.signal_id)
                    state["identities"].add((signal.artifact_id, signal.run_id))
                    state["findings"] += signal.signal_type != "dast-summary"
                    yield signal

            return compact_summary_dast(signals())
        items = []
        while True:
            event, value = next(events)
            if event == "end_array":
                return items
            items.append(_value(events, event, value, (*path, "item"), state))
    if event not in {"string", "number", "boolean", "null"}:
        raise ValueError("invalid report value")
    if state.get("overview"):
        state["characters"] += len(value) if isinstance(value, str) else 8
        if state["characters"] > 256 * 1024:
            raise ValueError("report overview exceeds its display budget")
    return float(value) if isinstance(value, Decimal) else value


def load_overview_report(path: Path) -> dict[str, Any]:
    """Project a file version already validated by the summary index."""
    opener = gzip.open if path.name.endswith(".gz") else open
    with opener(path, "rb") as stream:
        raw = stream.read(64 * 1024 * 1024 + 1)
    if len(raw) > 64 * 1024 * 1024:
        raise ValueError("report exceeds its interactive display budget")
    try:
        events = iter(ijson.basic_parse(io.BytesIO(raw)))
        event, value = next(events)
        result = _value(events, event, value, (), {"overview": True, "characters": 0})
        if not isinstance(result, dict) or next(events, None) is not None:
            raise ValueError("invalid report overview")
        return result
    except (StopIteration, ijson.JSONError) as exc:
        raise ValueError("invalid report JSON") from exc


def load_summary_report(path: Path) -> tuple[AnalysisReport, dict[str, int]]:
    """Keep the existing contract and observation rules; omit only unused JSON fields."""
    opener = gzip.open if path.name.endswith(".gz") else open
    state: dict[str, Any] = {"ids": set(), "identities": set(), "findings": 0}
    try:
        with opener(path, "rb") as stream:
            events = iter(ijson.basic_parse(stream))
            event, value = next(events)
            document = _value(events, event, value, (), state)
            if next(events, None) is not None:
                raise ValueError("multiple report documents")
    except (StopIteration, ijson.JSONError) as exc:
        raise ValueError("invalid report JSON") from exc
    if not isinstance(document, dict):
        raise ValueError("report must be an object")
    bundle = SignalBundle.model_validate(document.get("dast_signals"))
    if any(pair != (bundle.artifact_id, bundle.run_id) for pair in state["identities"]):
        raise ValueError("report signal identity mismatch")
    sast = SignalBundle.model_validate(document.get("sast_signals"))
    available = state["ids"] | {s.signal_id for s in sast.signals}
    retained = {s.signal_id for s in (*sast.signals, *bundle.signals)}
    for verdict in [
        document.get("raw_llm_verdict"),
        document.get("final_verdict"),
        *document.get("adjudication_records", []),
    ]:
        if not isinstance(verdict, dict):
            raise ValueError("invalid verdict")
        cited = [UUID(str(value)) for value in verdict.get("evidence_signal_ids", [])]
        if not set(cited).issubset(available):
            raise ValueError("report cites an unknown signal")
        # Only this internal summary projection omits detailed trace references.
        verdict["evidence_signal_ids"] = [value for value in cited if value in retained]
    document["sast_signals"], document["dast_signals"] = sast, bundle
    return AnalysisReport.model_validate(document), {"dast_finding_count": state["findings"]}

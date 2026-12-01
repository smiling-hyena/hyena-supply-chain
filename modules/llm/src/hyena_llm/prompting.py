"""Deterministic, compact projection of model-visible Hyena evidence.

The shared contracts remain the audit source.  This module only changes the wire
representation sent to the local model and never reads or executes package files.
"""

from __future__ import annotations

import json
from typing import Any

COMPACT_INPUT_VERSION = "signal-table-v1"
SIGNAL_COLUMNS = (
    "id",
    "type",
    "severity",
    "confidence",
    "producer",
    "schema",
    "tags",
    "context",
    "payload",
    "evidence",
)
EVIDENCE_COLUMNS = ("kind", "path_ref", "line_start", "line_end", "excerpt")

# Rank used to order the signal table the model reads. Severity first, so the
# strongest evidence is never buried behind filler.
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _row_order(row: list[Any]) -> tuple[Any, ...]:
    """Order signal rows by what they mean, not by their identifier.

    This used to sort on ``row[0]`` -- the signal_id, which is a fresh ``uuid4``
    on every run (``SignalRecord.signal_id`` has ``default_factory=uuid4``). Two
    runs over byte-identical input therefore handed the model the same evidence in
    a different order each time, which is both a reproducibility leak between
    sessions and a way for the one finding that decides the verdict to land
    anywhere in the table. Severity-first ordering fixes both: the ranking is
    stable across runs and a critical finding is read first. The signal_id stays
    as the final tiebreak so the projection is still a total order.
    """

    severity = _SEVERITY_RANK.get(_canonical_severity(row[2]), len(_SEVERITY_RANK))
    confidence = row[3] if isinstance(row[3], (int, float)) else -1.0
    evidence = row[9][0] if isinstance(row[9], list) and row[9] else []
    path_ref = evidence[1] if len(evidence) > 1 and isinstance(evidence[1], int) else -1
    line = evidence[2] if len(evidence) > 2 and isinstance(evidence[2], int) else -1
    return (severity, -confidence, str(row[1]), path_ref, line, str(row[0]))


# How many of the strongest signals are repeated in a labelled form ahead of the table.
# The table stays complete; this only spells out the few rows a verdict usually turns on.
LEADING_SIGNAL_DETAIL = 3


def _leading_signal(row: list[Any], locations: list[str]) -> dict[str, Any]:
    """Restate one signal row with its field names, and its path spelled out.

    ``signal_rows`` is positional and its evidence paths are integer references into
    ``paths``. That is compact, but it asks the reader to hold two lookup tables while
    deciding, and the smaller local models drop that mapping -- they answered "no
    execution chain in signals" on input whose first row was a critical
    download-and-execute. The table is still the complete record; this block just
    removes the indirection for the rows most likely to decide the verdict.
    """

    payload = row[8] if isinstance(row[8], dict) else {}
    evidence = row[9][0] if isinstance(row[9], list) and row[9] else []
    path_ref = evidence[1] if len(evidence) > 1 and isinstance(evidence[1], int) else None
    detail: dict[str, Any] = {
        "id": row[0],
        "type": row[1],
        "severity": row[2],
        "confidence": row[3],
    }
    for key in ("tier", "entry_point"):
        if payload.get(key) is not None:
            detail[key] = payload[key]
    if evidence:
        detail["evidence"] = {
            "path": locations[path_ref]
            if path_ref is not None and path_ref < len(locations)
            else None,
            "line": evidence[2] if len(evidence) > 2 else None,
            "excerpt": evidence[4] if len(evidence) > 4 else None,
        }
    return detail


def _canonical_severity(value: object) -> str:
    """Read a severity that may arrive as a plain string or as a StrEnum member."""

    if isinstance(value, str):
        return value
    inner = getattr(value, "value", None)
    return inner if isinstance(inner, str) else ""


def _canonical(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def visible_signal_ids(value: dict[str, Any]) -> set[str]:
    """Return signal IDs from either the contract-shaped or compact projection."""

    found: set[str] = set()
    for bundle_name in ("sast_signals", "dast_signals"):
        bundle = value.get(bundle_name)
        if not isinstance(bundle, dict):
            continue
        signals = bundle.get("signals")
        if isinstance(signals, list):
            for signal in signals:
                if isinstance(signal, dict) and isinstance(signal.get("signal_id"), str):
                    found.add(signal["signal_id"])
        rows = bundle.get("signal_rows")
        if isinstance(rows, list):
            for row in rows:
                if isinstance(row, list) and row and isinstance(row[0], str):
                    found.add(row[0])
    return found


def compact_model_input(value: dict[str, Any]) -> dict[str, Any]:
    """Replace repeated signal/evidence keys and paths with deterministic tables."""

    original_ids = visible_signal_ids(value)
    locations = sorted(
        {
            evidence["location"]
            for bundle_name in ("sast_signals", "dast_signals")
            if isinstance((bundle := value.get(bundle_name)), dict)
            for signal in bundle.get("signals", [])
            if isinstance(signal, dict)
            for evidence in signal.get("evidence", [])
            if isinstance(evidence, dict) and isinstance(evidence.get("location"), str)
        }
    )
    path_refs = {path: index for index, path in enumerate(locations)}
    result = {
        key: child for key, child in value.items() if key not in {"sast_signals", "dast_signals"}
    }
    result["compact_input_version"] = COMPACT_INPUT_VERSION
    result["paths"] = locations
    result["evidence_columns"] = list(EVIDENCE_COLUMNS)
    duplicate_evidence = 0

    for bundle_name in ("sast_signals", "dast_signals"):
        source = value.get(bundle_name)
        if not isinstance(source, dict):
            continue
        compact_bundle = {key: child for key, child in source.items() if key != "signals"}
        rows: list[list[object]] = []
        signals = source.get("signals")
        for signal in signals if isinstance(signals, list) else []:
            if not isinstance(signal, dict):
                continue
            evidence_rows: list[list[object]] = []
            seen: set[str] = set()
            evidence_items = signal.get("evidence")
            for evidence in evidence_items if isinstance(evidence_items, list) else []:
                if not isinstance(evidence, dict):
                    continue
                location = evidence.get("location")
                row = [
                    evidence.get("kind"),
                    path_refs.get(location) if isinstance(location, str) else None,
                    evidence.get("line_start"),
                    evidence.get("line_end"),
                    evidence.get("excerpt"),
                ]
                fingerprint = _canonical(row)
                if fingerprint in seen:
                    duplicate_evidence += 1
                    continue
                seen.add(fingerprint)
                evidence_rows.append(row)
            producer = signal.get("producer")
            producer_name = producer.get("name") if isinstance(producer, dict) else None
            rows.append(
                [
                    signal.get("signal_id"),
                    signal.get("signal_type"),
                    signal.get("severity"),
                    signal.get("confidence"),
                    producer_name,
                    signal.get("payload_schema"),
                    signal.get("semantic_tags", []),
                    signal.get("analysis_context", {}),
                    signal.get("payload", {}),
                    evidence_rows,
                ]
            )
        rows.sort(key=_row_order)
        compact_bundle["signal_columns"] = list(SIGNAL_COLUMNS)
        # Only worth restating when the table is long enough that reading it costs
        # something. A table no longer than the cap is read directly, and duplicating
        # it would make the projection larger than the input it replaces.
        if len(rows) > LEADING_SIGNAL_DETAIL:
            compact_bundle["leading_signals"] = [
                _leading_signal(row, locations) for row in rows[:LEADING_SIGNAL_DETAIL]
            ]
        compact_bundle["signal_rows"] = rows
        result[bundle_name] = compact_bundle

    if visible_signal_ids(result) != original_ids:
        raise ValueError("compact LLM input changed the visible signal ID set")
    policy = result.get("input_policy")
    if isinstance(policy, dict):
        policy["compact_input_version"] = COMPACT_INPUT_VERSION
        policy["deduplicated_evidence_items"] = duplicate_evidence
    return result

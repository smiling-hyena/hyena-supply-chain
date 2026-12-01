"""`network_iocs` from either runtime's summary.json -> the contract.

Both extractors (npm `analysis/extractor/signals_network_iocs.go`, PyPI
`backend/app/signals.py`) join every destination the package aimed at -- DNS
queries, connect() targets, TLS SNI, sinkholed requests -- into one row per
destination, and put the external subset in summary.json, the file the adapters
already load. This module only translates those rows; it is not a second analysis.

Two outputs, as in the upstream Dast adapter:

* `remote_payload_attempts` fills `ExecutionReport.remote_payload_attempts`, which
  existed in the contract and was never filled, so every bundle said "no remote
  payload attempts" whatever the package did.
* `network_ioc_signals` emits one `dast.network.attempted_destination` signal per
  destination. A consumer that renders signals and not the execution report would
  otherwise never see where the package tried to send.
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import suppress
from datetime import datetime
from typing import Any
from uuid import UUID

from hyena_contracts import (
    Evidence,
    ProducerInfo,
    RemotePayloadAttempt,
    SignalEnvelope,
    SignalSeverity,
)

ATTEMPTED_DESTINATION_SIGNAL_TYPE = "dast.network.attempted_destination"
ATTEMPTED_DESTINATION_PAYLOAD_SCHEMA = "hyena.dast.network-attempted-destination.v1"

IocGrade = Callable[[dict], tuple[SignalSeverity, float, dict]]


def _rows(summary_iocs: object) -> list[dict]:
    if not isinstance(summary_iocs, list):
        return []
    return [ioc for ioc in summary_iocs if isinstance(ioc, dict) and ioc.get("value")]


def _first_int(values: object) -> int | None:
    if isinstance(values, list) and values:
        with suppress(TypeError, ValueError):
            return int(values[0])
    return None


def _parse_occurred_at(value: Any) -> datetime | None:
    """Timestamps come from three clocks and older runs may carry none at all; an
    unparseable stamp drops to None rather than failing the whole bundle."""
    if not isinstance(value, str) or not value:
        return None
    with suppress(ValueError):
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    return None


def remote_payload_attempts(summary_iocs: object) -> list[RemotePayloadAttempt]:
    """One attempt per destination, not per request.

    `blocked` stays False and `sinkholed` True because that is what the sandbox does --
    it answers rather than drops -- and `responded` is True only when the sinkhole
    actually replied to a request, which is not the case for a destination seen only as
    a DNS lookup or a connect().
    """
    attempts: list[RemotePayloadAttempt] = []
    for ioc in _rows(summary_iocs):
        is_domain = ioc.get("type") == "domain"
        schemes = ioc.get("schemes") or []
        paths = ioc.get("paths") or []
        methods = ioc.get("methods") or []
        observed = ioc.get("observed_via") or []
        # `sni` is a TLS field. A plain-HTTP destination is known from its Host header
        # and a DNS-only one from the query alone; calling either an SNI would state a
        # ClientHello that never existed.
        saw_tls = "tls_sni" in observed or "https" in schemes
        # The contract has no plain host field, so a destination with no scheme would
        # otherwise have nowhere to go -- url carries the bare name.
        if is_domain and schemes:
            url: str | None = f"{schemes[0]}://{ioc['value']}{paths[0] if paths else ''}"
        else:
            url = str(ioc["value"]) if is_domain else None
        attempts.append(
            RemotePayloadAttempt(
                url=url,
                ip=None if is_domain else str(ioc["value"]),
                port=_first_int(ioc.get("ports")),
                protocol=str(schemes[0]) if schemes else None,
                method=str(methods[0]) if methods else None,
                sni=str(ioc["value"]) if (is_domain and saw_tls) else None,
                blocked=False,
                sinkholed=True,
                responded="sinkholed_request" in observed,
                occurred_at=_parse_occurred_at(ioc.get("first_seen")),
            )
        )
    return attempts


def _ioc_where(ioc: dict) -> str:
    """host:port, or the bare value when no port was observed."""
    port = _first_int(ioc.get("ports"))
    return f"{ioc['value']}:{port}" if port is not None else str(ioc["value"])


def _ioc_title(ioc: dict) -> str:
    """What was attempted: a captured request is a transmission attempt, a connect()
    with no DNS lookup behind it is a hardcoded address, a lookup alone is neither."""
    where, observed = _ioc_where(ioc), ioc.get("observed_via") or []
    if "sinkholed_request" in observed:
        return f"Send attempt to {where}"
    if "connect" in observed and "dns_query" not in observed:
        return f"Direct connection attempt to {where} without a DNS lookup"
    if "connect" in observed:
        return f"Connection attempt to {where}"
    return f"Lookup of {where}"


def _ioc_reason(ioc: dict) -> str:
    hits = ioc.get("sensitive_pattern_hits") or []
    if hits:
        return (
            f"Request body/path matches sensitive-data patterns ({', '.join(map(str, hits))}). "
            f"Check what was sent and whether the destination is trusted"
        )
    if ioc.get("reached_real_destination"):
        return "The connection reached the actual destination"
    return (
        "The sinkhole intercepted it and it did not reach the real server. The attempt itself is "
        "an observed fact"
    )


def _ioc_excerpt(ioc: dict) -> str:
    lines = [f"Destination: {_ioc_where(ioc)}"]
    if ioc.get("methods") and ioc.get("paths"):
        lines.append(f"Request: {ioc['methods'][0]} {ioc['paths'][0]}")
    if ioc.get("schemes"):
        lines.append(f"Protocol: {', '.join(map(str, ioc['schemes']))}")
    if ioc.get("resolved_ips"):
        lines.append(f"DNS response: {', '.join(map(str, ioc['resolved_ips']))}")
    if ioc.get("body_sha256"):
        lines.append(f"Body sha256: {ioc['body_sha256'][0]}")
    lines.append(f"Observed via: {', '.join(map(str, ioc.get('observed_via') or [])) or 'none'}")
    lines.append(f"Attempts: {ioc.get('attempts', 0)}")
    lines.append(
        "Reached actual destination: yes"
        if ioc.get("reached_real_destination")
        else "Reached actual destination: no"
    )
    return "\n".join(lines)


def network_ioc_signals(
    summary_iocs: object,
    *,
    ecosystem: str,
    artifact_id: UUID,
    run_id: UUID,
    producer: ProducerInfo,
    grade: IocGrade,
) -> list[SignalEnvelope]:
    """One `dast.network.attempted_destination` signal per destination.

    `grade` is the caller's: each adapter owns its behaviour policy table and returns
    (severity, confidence, policy payload) for the row.
    """
    signals: list[SignalEnvelope] = []
    for ioc in _rows(summary_iocs):
        severity, confidence, policy_payload = grade(ioc)
        where = _ioc_where(ioc)
        paths = ioc.get("paths") or []
        signals.append(
            SignalEnvelope(
                artifact_id=artifact_id,
                run_id=run_id,
                producer=producer,
                signal_type=ATTEMPTED_DESTINATION_SIGNAL_TYPE,
                severity=severity,
                confidence=confidence,
                evidence=[
                    Evidence(
                        kind="network_ioc",
                        location=f"{where}{paths[0] if paths else ''}",
                        excerpt=_ioc_excerpt(ioc),
                    )
                ],
                payload_schema=ATTEMPTED_DESTINATION_PAYLOAD_SCHEMA,
                payload={
                    "ecosystem": ecosystem,
                    "title": _ioc_title(ioc),
                    "reason": _ioc_reason(ioc),
                    "destination": where,
                    "ioc": ioc,
                    **({"severity_policy": policy_payload} if policy_payload else {}),
                },
            )
        )
    return signals

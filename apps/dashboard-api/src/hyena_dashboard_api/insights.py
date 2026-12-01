"""Read-only overview cohorts over the complete, reviewed summary history.

Cases and latency use each artifact target's first automatic flag. New-package
counts and the trend use the earliest such flag for ecosystem/name, across
versions and hashes. A later artifact can therefore appear in cases without
being counted as a newly detected package. Human reviews never cross hashes.
"""

from __future__ import annotations

import math
from collections import defaultdict
from datetime import UTC, date, datetime, timedelta
from statistics import median
from typing import Any

from .queries import date_range

Row = dict[str, Any]
KST = timedelta(hours=9)


def _time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.astimezone(UTC) if parsed.tzinfo else None
    except ValueError:
        return None


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _day(value: datetime | None) -> str | None:
    return (value + KST).date().isoformat() if value is not None else None


def _package(row: Row) -> tuple[str, str]:
    return row["ecosystem"], row["name"]


def _target(row: Row) -> tuple[str, ...]:
    # Unknown hashes cannot link two reports, even with identical package versions.
    return (
        *_package(row),
        str(row.get("version") or ""),
        "hash:" + row["sha256"] if row.get("sha256") else "report:" + row["report_id"],
    )


def _review(row: Row, outcome: str) -> bool:
    return row.get("review_status") == "completed" and row.get("review_outcome") == outcome


def _detected(row: Row) -> tuple[datetime | None, str | None]:
    verdict = _time(row.get("verdict_at"))
    if verdict is not None:
        return verdict, "verdict_at"
    created = _time(row.get("created_at"))
    return created, "created_at" if created is not None else None


def _latest_review(rows: list[Row]) -> Row | None:
    reviewed = [r for r in rows if r.get("review_status") == "completed"]
    return max(
        reviewed,
        key=lambda r: (
            _time(r.get("review_updated_at"))
            or _time(r.get("created_at"))
            or datetime.min.replace(tzinfo=UTC),
            r["report_id"],
        ),
        default=None,
    )


def _stats(values: list[float]) -> Row:
    ordered = sorted(values)
    return {
        "median_seconds": median(ordered) if ordered else None,
        # Nearest-rank percentile: recorded observations, without interpolation.
        "p90_seconds": ordered[math.ceil(len(ordered) * 0.9) - 1] if ordered else None,
    }


def overview_insights(rows: list[Row], filters: Row, registry: Row) -> Row:
    """Aggregate full history without changing reports or inventing missing times."""
    if filters.get("period") == "custom":
        try:
            lower, upper = filters.get("from"), filters.get("to")
            if not isinstance(lower, str) or not isinstance(upper, str):
                raise ValueError
            if date.fromisoformat(lower).isoformat() != lower:
                raise ValueError
            if date.fromisoformat(upper).isoformat() != upper or lower > upper:
                raise ValueError
        except ValueError:
            empty = overview_insights([], {"period": "all"}, {"status": "unavailable"})
            empty["period"] = {
                "from": filters.get("from"),
                "to": filters.get("to"),
                "timezone": "Asia/Seoul",
                "valid": False,
                "error": "invalid_date_range",
            }
            return empty
    start, end = date_range(filters)

    def in_period(at: datetime | None) -> bool:
        local = _day(at)
        return local is not None and (not start or local >= start) and (not end or local <= end)

    eco = filters.get("eco")
    history = [r for r in rows if not eco or eco == "all" or r.get("ecosystem") == eco]
    targets: dict[tuple[str, ...], list[Row]] = defaultdict(list)
    for r in history:
        targets[_target(r)].append(r)

    supplied = registry.get("records")
    registry_known = isinstance(supplied, list) and registry.get("status") not in (
        "unavailable",
        "error",
        "unknown",
        "loading",
        "disabled",
    )
    records = (
        [r for r in supplied if isinstance(r, dict)]
        if registry_known and isinstance(supplied, list)
        else []
    )
    records = [r for r in records if not eco or eco == "all" or r.get("ecosystem") == eco]
    matches: dict[tuple[str, str, str], list[Row]] = defaultdict(list)
    for record in records:
        if record.get("withdrawn"):
            continue
        versions = record.get("versions")
        for version in versions if isinstance(versions, list) else []:
            if isinstance(version, str):
                matches[(record.get("ecosystem", ""), record.get("name", ""), version)].append(
                    record
                )

    cases = []
    manual_only: set[tuple[str, str]] = set()
    excluded_false_positive = 0
    missing_detection = 0
    for reports in targets.values():
        review = _latest_review(reports)
        if review is not None and _review(review, "false_positive"):
            excluded_false_positive += 1
            continue
        flags = [
            r
            for r in reports
            if r.get("final_label") in ("suspicious", "malicious")
            and not _review(r, "false_positive")
        ]
        if not flags:
            if review is not None and _review(review, "confirmed_malicious"):
                manual_only.add(_package(review))
            continue
        dated = [
            (at, r["report_id"], basis, r)
            for r in flags
            if (at := _detected(r)[0]) is not None
            for basis in [_detected(r)[1]]
        ]
        if not dated:
            missing_detection += 1
            continue
        detected, _, basis, first = min(dated, key=lambda x: (x[0], x[1]))
        relevant = matches.get((*_package(first), first.get("version", "")), [])
        human = review is not None and _review(review, "confirmed_malicious")
        confirmation = "human" if human else "mal" if relevant else None
        published, collected = _time(first.get("published_at")), _time(first.get("collected_at"))
        missing = published is None or collected is None or basis != "verdict_at"
        valid = (
            published is not None and collected is not None and published <= collected <= detected
        )
        publication_seconds = (
            (detected - published).total_seconds() if valid and published is not None else None
        )
        collection_seconds = (
            (detected - collected).total_seconds() if valid and collected is not None else None
        )
        if confirmation is None:
            latency_status = "excluded_unconfirmed"
        elif first.get("is_live_collection") is not True:
            latency_status = "excluded_not_live"
        elif missing:
            latency_status = "missing"
        elif not valid:
            latency_status = "invalid_order"
        else:
            latency_status = "measured"
        cases.append(
            {
                "report_id": first["report_id"],
                "ecosystem": first["ecosystem"],
                "name": first["name"],
                "version": first.get("version"),
                "sha256": first.get("sha256"),
                "filename": first.get("filename"),
                "first_detection_at": _iso(detected),
                "detection_time_source": basis,
                "detection_time_fallback": basis == "created_at",
                "published_at": _iso(published),
                "collected_at": _iso(collected),
                "publication_to_detection_seconds": publication_seconds,
                "collection_to_detection_seconds": collection_seconds,
                "is_live_collection": first.get("is_live_collection") is True,
                "latency_status": latency_status,
                "confirmation": confirmation,
                "confirmation_report_id": review["report_id"] if human and review else None,
                "mal_ids": sorted({r["id"] for r in relevant if isinstance(r.get("id"), str)}),
                "mal_records": [
                    {"id": r["id"], "url": r.get("url"), "published_at": r.get("published_at")}
                    for r in relevant
                    if isinstance(r.get("id"), str)
                ],
                "mal_status": "known" if registry_known else "unknown",
                "reason": first.get("final_reason"),
                "final_label": first.get("final_label"),
            }
        )

    package_cases: dict[tuple[str, str], list[Row]] = defaultdict(list)
    for case in cases:
        package_cases[_package(case)].append(case)
    new_packages = []
    for package, items in package_cases.items():
        earliest = min(items, key=lambda c: (c["first_detection_at"], c["report_id"]))
        if in_period(_time(earliest["first_detection_at"])):
            new_packages.append((package, earliest, any(c["confirmation"] for c in items)))

    scoped_cases = [c for c in cases if in_period(_time(c["first_detection_at"]))]
    measured = [c for c in scoped_cases if c["latency_status"] == "measured"]
    publication = [c["publication_to_detection_seconds"] for c in measured]
    collection = [c["collection_to_detection_seconds"] for c in measured]
    latency = {
        **_stats(publication),
        "measured": len(measured),
        "missing": sum(c["latency_status"] == "missing" for c in scoped_cases),
        "excluded": sum(
            c["latency_status"].startswith("excluded") or c["latency_status"] == "invalid_order"
            for c in scoped_cases
        ),
        "excluded_not_live": sum(c["latency_status"] == "excluded_not_live" for c in scoped_cases),
        "excluded_unconfirmed": sum(
            c["latency_status"] == "excluded_unconfirmed" for c in scoped_cases
        ),
        "invalid_order": sum(c["latency_status"] == "invalid_order" for c in scoped_cases),
        "collection_to_detection": _stats(collection),
    }
    trend_packages: dict[str, set[tuple[str, str]]] = defaultdict(set)
    trend_latencies: dict[str, list[float]] = defaultdict(list)
    for package, first, _ in new_packages:
        local = _day(_time(first["first_detection_at"]))
        if local is not None:
            trend_packages[local].add(package)
    for case in measured:
        local = _day(_time(case["first_detection_at"]))
        if local is not None:
            trend_latencies[local].append(case["publication_to_detection_seconds"])
    days = sorted(set(trend_packages) | set(trend_latencies))
    trend = [
        {
            "date": day,
            "packages": len(trend_packages[day]),
            "latency_median_seconds": median(trend_latencies[day])
            if trend_latencies[day]
            else None,
            "latency_measured": len(trend_latencies[day]),
        }
        for day in days[-366:]
    ]
    known_report_ids = {row["report_id"] for row in history}
    records = [
        {
            **record,
            "report_ids": list(
                dict.fromkeys(
                    [
                        value
                        for value in record.get("report_ids", [])
                        if isinstance(value, str) and value in known_report_ids
                    ]
                    + [case["report_id"] for case in cases if record.get("id") in case["mal_ids"]]
                )
            )[:8],
        }
        for record in records
    ]
    registered = [r for r in records if in_period(_time(r.get("published_at")))]
    registered.sort(key=lambda r: (r.get("published_at", ""), r.get("id", "")), reverse=True)
    scoped_cases.sort(
        key=lambda c: (bool(c["confirmation"]), c["first_detection_at"], c["report_id"]),
        reverse=True,
    )
    return {
        "period": {"from": start, "to": end, "timezone": "Asia/Seoul", "valid": True},
        "confirmed_packages": sum(bool(confirmed) for _, _, confirmed in new_packages),
        "candidate_packages": sum(not confirmed for _, _, confirmed in new_packages),
        "cases": scoped_cases[:8],
        "cases_total": len(scoped_cases),
        "latency": latency,
        "trend": trend,
        "trend_truncated": len(days) > 366,
        "missing_first_detection_targets": missing_detection,
        "excluded_false_positive_targets": excluded_false_positive,
        "manual_confirmed_without_detection_packages": len(manual_only - package_cases.keys()),
        "registrations": {
            "status": registry.get("status") or ("available" if registry_known else "unavailable"),
            "checked_at": registry.get("checked_at"),
            "stale": registry.get("stale"),
            "records": registered,
            "period_total": len(
                {
                    r["id"]
                    for r in registered
                    if isinstance(r.get("id"), str) and not r.get("withdrawn")
                }
            )
            if registry_known
            else None,
            "total": len(
                {
                    r["id"]
                    for r in records
                    if isinstance(r.get("id"), str) and not r.get("withdrawn")
                }
            )
            if registry_known
            else None,
            "withdrawn_total": len(
                {r["id"] for r in records if isinstance(r.get("id"), str) and r.get("withdrawn")}
            )
            if registry_known
            else None,
            "missing_published_at": sum(_time(r.get("published_at")) is None for r in records)
            if registry_known
            else None,
        },
        "definitions": {
            "packages": (
                "Counted by each package's first automatic detection date over the full "
                "history. Confirmed packages are excluded from the candidate count"
            ),
            "cases": (
                "Based on the first automatic detection date of the same file. Review results "
                "for different hashes are not merged"
            ),
            "latency": (
                "Uses only valid timestamps of confirmed live-collected targets. P90 uses the "
                "nearest-rank method"
            ),
            "registrations": (
                "Counts active unique IDs by MAL publication date. Withdrawn records are "
                "counted separately"
            ),
        },
    }

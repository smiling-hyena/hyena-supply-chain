"""Current registry context, separate from immutable analysis reports."""

from __future__ import annotations

import json
import re
from collections import OrderedDict
from datetime import UTC, datetime
from threading import Lock
from time import monotonic
from typing import Any
from urllib.parse import quote
from urllib.request import Request, urlopen

_CACHE: OrderedDict[str, tuple[float, dict[str, Any] | None, int]] = OrderedDict()
_LOCK = Lock()


def _json(url: str) -> dict[str, Any] | None:
    # Only callers below construct URLs, using fixed HTTPS origins. Cache failures
    # briefly too; opening another report must not hammer a rate-limited service.
    with _LOCK:
        cached = _CACHE.get(url)
        if cached and cached[0] > monotonic():
            _CACHE.move_to_end(url)
            return cached[1]
    data = b""
    try:
        request = Request(
            url, headers={"Accept": "application/json", "User-Agent": "Hyena-Dashboard/0.1"}
        )
        with urlopen(request, timeout=5) as response:
            data = response.read(16 * 1024 * 1024 + 1)
        result = json.loads(data) if len(data) <= 16 * 1024 * 1024 else None
        if not isinstance(result, dict):
            result = None
        else:
            result["_hyena_fetched_at"] = datetime.now(UTC).isoformat()
    except (OSError, ValueError):
        result = None
    with _LOCK:
        _CACHE[url] = (
            monotonic() + (86400 if result is not None else 300),
            result,
            len(data) if result is not None else 0,
        )
        _CACHE.move_to_end(url)
        # Bound serialized source bytes as well as entry count: npm packuments
        # can be many megabytes each (decoded Python objects add overhead).
        while len(_CACHE) > 128 or sum(item[2] for item in _CACHE.values()) > 32 * 1024 * 1024:
            _CACHE.popitem(last=False)
    return result


def _date(value: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.astimezone(UTC) if parsed.tzinfo else None
    except (AttributeError, TypeError, ValueError):
        return None


def _name(value: Any) -> str | None:
    if isinstance(value, dict):
        value = value.get("name")
    return value.strip() if isinstance(value, str) and value.strip() else None


def _count(value: Any) -> int | None:
    return value if type(value) is int and value >= 0 else None


def _object(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _items(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _history(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    entries.sort(key=lambda row: _date(row["published_at"]) or datetime.min.replace(tzinfo=UTC))
    previous = None
    for row in entries:
        current = _date(row["published_at"])
        row["gap_days"] = (
            round((current - previous).total_seconds() / 86400, 1) if previous and current else None
        )
        previous = current
    return list(reversed(entries))


def package_context(ecosystem: str, name: str, version: str | None) -> dict[str, Any]:
    result: dict[str, Any] = {
        "status": "unavailable",
        "fetched_at": datetime.now(UTC).isoformat(),
        "author": None,
        "maintainers": [],
        "publisher": None,
        "publisher_status": "unknown",
        "publisher_basis": "No publisher comparison history",
        "prior_version_count": 0,
        "compared_version_count": 0,
        "releases": [],
        "downloads": None,
    }
    if ecosystem not in {"npm", "pypi"} or not name or len(name) > 214:
        return result
    if ecosystem == "npm" and not re.fullmatch(r"(?:@[A-Za-z0-9_.~-]+/)?[A-Za-z0-9_.~-]+", name):
        return result
    if ecosystem == "pypi" and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", name):
        return result
    if ecosystem == "pypi":
        name = re.sub(r"[-_.]+", "-", name).lower()
    encoded = quote(name, safe="")
    if ecosystem == "npm":
        package = _json(f"https://registry.npmjs.org/{encoded}")
        if package:
            result["status"] = "available"
            result["fetched_at"] = package.get("_hyena_fetched_at", result["fetched_at"])
            versions = _object(package.get("versions"))
            times = _object(package.get("time"))
            target = _object(versions.get(version or ""))
            result["author"] = _name(target.get("author"))
            result["maintainers"] = [
                n for item in _items(package.get("maintainers")) if (n := _name(item))
            ]
            publisher = _name(target.get("_npmUser"))
            result["publisher"] = publisher
            releases = [
                {
                    "version": v,
                    "published_at": t,
                    "publisher": _name(_object(versions.get(v)).get("_npmUser")),
                }
                for v, t in times.items()
                if v not in {"created", "modified"} and _date(t)
            ]
            result["releases"] = _history(releases)
            target_date = _date(times.get(version or ""))
            prior = [
                r
                for r in releases
                if target_date
                and (published := _date(r["published_at"])) is not None
                and published < target_date
            ]
            result["prior_version_count"] = len(prior)
            result["compared_version_count"] = sum(bool(r["publisher"]) for r in prior)
            dated = bool(target_date) and all(_date(times.get(v)) for v in versions)
            if publisher and prior:
                if any(
                    r["publisher"] and r["publisher"].casefold() == publisher.casefold()
                    for r in prior
                ):
                    result["publisher_status"] = "existing"
                elif all(r["publisher"] for r in prior) and dated:
                    result["publisher_status"] = "new"
                result["publisher_basis"] = (
                    f"Compared with {result['compared_version_count']} of the previous "
                    f"{len(prior)} versions that have publisher info · based on the remaining "
                    f"history"
                )
            elif target_date and not prior and dated:
                result["publisher_status"] = "first_release"
                result["publisher_basis"] = (
                    "This is the first verifiable release, so there is no earlier version to "
                    "compare."
                )
        stats = _json(f"https://api.npmjs.org/downloads/point/last-week/{encoded}")
        if stats and _count(stats.get("downloads")) is not None:
            result["downloads"] = {
                "count": stats["downloads"],
                "start": stats.get("start"),
                "end": stats.get("end"),
                "source": "npm",
                "period": "Last 7 aggregated days",
            }
            result["downloads"]["fetched_at"] = stats.get("_hyena_fetched_at")
    else:
        package = _json(f"https://pypi.org/pypi/{encoded}/json")
        if package:
            result["status"] = "available"
            result["fetched_at"] = package.get("_hyena_fetched_at", result["fetched_at"])
            info = _object(package.get("info"))
            if version and info.get("version") != version:
                target = _json(f"https://pypi.org/pypi/{encoded}/{quote(version, safe='')}/json")
                info = _object((target or {}).get("info"))
            result["author"] = _name(info.get("author"))
            roles = _items(_object(package.get("ownership")).get("roles"))
            result["maintainers"] = [n for role in roles if (n := _name(_object(role).get("user")))]
            result["declared_maintainer"] = _name(info.get("maintainer"))
            result["publisher_basis"] = (
                "The author is the package's declared information. The actual per-version "
                "publisher history cannot be verified."
            )
            releases = []
            for v, files in _object(package.get("releases")).items():
                dates = [_date(_object(f).get("upload_time_iso_8601")) for f in _items(files)]
                dates = [d for d in dates if d]
                if dates:
                    releases.append(
                        {"version": v, "published_at": min(dates).isoformat(), "publisher": None}
                    )
            result["releases"] = _history(releases)
        stats = _json(f"https://pypistats.org/api/packages/{encoded}/recent?period=week")
        count = _count(_object((stats or {}).get("data")).get("last_week"))
        if count is not None:
            result["downloads"] = {
                "count": count,
                "start": None,
                "end": None,
                "source": "PyPI Stats · known mirrors excluded",
                "period": "Last 7 days · the provider does not report exact aggregation dates",
            }
            result["downloads"]["fetched_at"] = (stats or {}).get("_hyena_fetched_at")
    return result

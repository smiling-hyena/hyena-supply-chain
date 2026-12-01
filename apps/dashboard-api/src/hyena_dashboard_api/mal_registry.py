"""Small, read-only OpenSSF MAL metadata view for the dashboard."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime
from pathlib import Path
from threading import Condition
from time import monotonic
from typing import Any
from urllib.error import URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen
from uuid import UUID

_RAW_ROOT = "https://raw.githubusercontent.com/ossf/malicious-packages/main/osv/malicious"
_GITHUB_ROOT = "https://github.com/ossf/malicious-packages/blob/main/osv/malicious"
_MAX_SOURCE_BYTES = 4 * 1024 * 1024
_MAX_RESULT_BYTES = 1024 * 1024
_MAX_CONFIG_BYTES = 32 * 1024
# One hour, not one day: an OpenSSF merge adds our FINDER credit to a record that
# may already be cached, and a longer cache would keep showing the old record.
_CACHE_SECONDS = 60 * 60
_FAILURE_CACHE_SECONDS = 5 * 60
_TEAM_ALIASES = {"smiling-hyena", "smile-hyena"}
_MAL_ID = re.compile(r"MAL-[0-9]{4}-[0-9]{5}\Z")
_NPM_NAME = re.compile(r"(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*\Z", re.I)
_PYPI_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,213}\Z")
_TRUSTED_EVIDENCE_HOSTS = {"dashboard.example.org"}
# The default operator list is empty; the operator points HYENA_DASHBOARD_MAL_SOURCES_FILE at a
# metadata-only list of records to show.
_SEEDS: tuple[dict[str, str], ...] = ()
_CONDITION = Condition()
_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_LOADING: set[str] = set()

# Discovery: which MAL ids exist for the packages people confirmed malicious. The list
# above and the operator file have to be edited by hand every time OpenSSF merges one of
# our reports; asking OSV per confirmed package finds the new id without that.
# Only the id and the package name OSV records are taken from OSV. Each record is still
# read from the OpenSSF repository and kept only when we are its finder, so an id
# someone else reported first is dropped.
_DISCOVERY_ENV = "HYENA_DASHBOARD_MAL_DISCOVERY"
# Where found ids are kept across restarts. A confirmed package leaves the candidates when
# its reports are pruned; an id found once must not leave the list with them.
_DISCOVERED_FILE_ENV = "HYENA_DASHBOARD_MAL_DISCOVERED_FILE"
_OSV_QUERY_URL = "https://api.osv.dev/v1/query"
_OSV_ECOSYSTEMS = {"npm": "npm", "pypi": "PyPI"}
_DISCOVERY_SECONDS = 60 * 60  # an id merged now shows up within the hour
_DISCOVERY_FAILURE_SECONDS = 5 * 60
_DISCOVERY_PER_REFRESH = 50
_DISCOVERED_LIMIT = 200
_DISCOVERY_LOCK = Condition()
# (ecosystem, normalized name) -> (expires at, ((MAL id, package name OSV records), ...))
_DISCOVERED: dict[tuple[str, str], tuple[float, tuple[tuple[str, str], ...]]] = {}
# Ids read from or written to the discovered file: (MAL id, ecosystem, package name).
_KEPT: set[tuple[str, str, str]] = set()
_KEPT_STATE = {"loaded": False}


def discovery_enabled() -> bool:
    return os.environ.get(_DISCOVERY_ENV, "").strip().lower() == "osv"


def _valid_name(ecosystem: str, name: Any) -> bool:
    if not isinstance(name, str) or name in {".", ".."}:
        return False
    if ecosystem == "npm":
        return _NPM_NAME.fullmatch(name) is not None
    return ecosystem == "pypi" and _PYPI_NAME.fullmatch(name) is not None


def _osv_ids(ecosystem: str, name: str) -> tuple[tuple[str, str], ...] | None:
    """(MAL id, package name as OSV records it) for one package; None when the query failed.

    The recorded name matters for PyPI: the OpenSSF file sits under the name the record
    uses (``evil-py``), which need not be how the report spelled it (``Evil_Py``).
    """

    body = json.dumps({"package": {"ecosystem": _OSV_ECOSYSTEMS[ecosystem], "name": name}}).encode()
    request = Request(
        _OSV_QUERY_URL,
        data=body,
        method="POST",
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": "Hyena-Dashboard",
        },
    )
    try:
        with urlopen(request, timeout=5) as response:
            raw = response.read(_MAX_SOURCE_BYTES + 1)
        if len(raw) > _MAX_SOURCE_BYTES:
            return None
        parsed = json.loads(raw)
    except (OSError, URLError, ValueError, UnicodeDecodeError):
        return None
    if not isinstance(parsed, dict):
        return None
    vulns = parsed.get("vulns")
    if vulns is None:
        return ()  # OSV answers {} for a package it knows nothing about
    if not isinstance(vulns, list):
        return None
    found: set[tuple[str, str]] = set()
    for vuln in vulns:
        if not isinstance(vuln, dict):
            continue
        record_id = vuln.get("id")
        if not isinstance(record_id, str) or not _MAL_ID.fullmatch(record_id):
            continue
        recorded = name
        affected = vuln.get("affected")
        for item in affected if isinstance(affected, list) else []:
            package = item.get("package") if isinstance(item, dict) else None
            if not isinstance(package, dict):
                continue
            candidate = package.get("name")
            if (
                str(package.get("ecosystem", "")).lower() == ecosystem
                and isinstance(candidate, str)
                and _valid_name(ecosystem, candidate)
                and _normalize_name(ecosystem, candidate) == _normalize_name(ecosystem, name)
            ):
                recorded = candidate
                break
        found.add((record_id, recorded))
    return tuple(sorted(found))


def _kept_path() -> Path | None:
    configured = os.environ.get(_DISCOVERED_FILE_ENV, "").strip()
    return Path(configured).expanduser() if configured else None


def _load_kept() -> None:
    """Read the discovered file once; anything malformed in it is skipped, not trusted."""

    if _KEPT_STATE["loaded"]:
        return
    _KEPT_STATE["loaded"] = True
    path = _kept_path()
    if path is None:
        return
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > _MAX_CONFIG_BYTES * 8:
            return
        parsed = json.loads(path.read_bytes())
    except (OSError, ValueError, UnicodeDecodeError):
        return
    for item in parsed if isinstance(parsed, list) else []:
        if not isinstance(item, dict):
            continue
        record_id, ecosystem, name = item.get("id"), item.get("ecosystem"), item.get("name")
        if (
            isinstance(record_id, str)
            and _MAL_ID.fullmatch(record_id)
            and isinstance(ecosystem, str)
            and ecosystem in _OSV_ECOSYSTEMS
            and isinstance(name, str)
            and _valid_name(ecosystem, name)
        ):
            _KEPT.add((record_id, ecosystem, name))


def _save_kept() -> None:
    path = _kept_path()
    if path is None:
        return
    rows = [
        {"id": record_id, "ecosystem": ecosystem, "name": name}
        for record_id, ecosystem, name in sorted(_KEPT)[:_DISCOVERED_LIMIT]
    ]
    try:
        temporary = path.with_name(path.name + ".tmp")
        temporary.write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
        temporary.replace(path)
    except OSError:
        pass  # kept in memory; the next success writes it again


def discover(candidates: Any) -> None:
    """Ask OSV about confirmed packages whose answer is missing or old. Background only.

    ``candidates`` is an iterable of ``(ecosystem, name)``. At most a bounded number of
    packages is asked per call, a few at a time, so one refresh never stalls on OSV.
    """

    if not discovery_enabled():
        return
    wanted: dict[tuple[str, str], str] = {}
    for item in candidates:
        try:
            ecosystem, name = item
        except (TypeError, ValueError):
            continue
        if not isinstance(ecosystem, str) or not isinstance(name, str):
            continue
        ecosystem = ecosystem.lower()
        if ecosystem in _OSV_ECOSYSTEMS and _valid_name(ecosystem, name):
            wanted.setdefault((ecosystem, _normalize_name(ecosystem, name)), name)
    now = monotonic()
    with _DISCOVERY_LOCK:
        _load_kept()
        due = [
            key for key in sorted(wanted) if key not in _DISCOVERED or _DISCOVERED[key][0] <= now
        ]
    due = due[:_DISCOVERY_PER_REFRESH]
    if not due:
        return
    added = False
    with ThreadPoolExecutor(max_workers=4, thread_name_prefix="hyena-mal-osv") as pool:
        futures = {pool.submit(_osv_ids, key[0], wanted[key]): key for key in due}
        for future in as_completed(futures):
            key = futures[future]
            try:
                found = future.result()
            except Exception:
                found = None
            with _DISCOVERY_LOCK:
                if found is None:
                    previous = _DISCOVERED.get(key, (0.0, ()))[1]
                    _DISCOVERED[key] = (monotonic() + _DISCOVERY_FAILURE_SECONDS, previous)
                    continue
                _DISCOVERED[key] = (monotonic() + _DISCOVERY_SECONDS, found)
                for record_id, name in found:
                    entry = (record_id, key[0], name)
                    if entry not in _KEPT:
                        _KEPT.add(entry)
                        added = True
    if added:
        with _DISCOVERY_LOCK:
            _save_kept()


def _discovered_sources() -> tuple[dict[str, str], ...]:
    with _DISCOVERY_LOCK:
        _load_kept()
        entries = set(_KEPT)
        for (ecosystem, _), (_, found) in _DISCOVERED.items():
            entries.update((record_id, ecosystem, name) for record_id, name in found)
    return tuple(
        {"id": record_id, "ecosystem": ecosystem, "name": name}
        for record_id, ecosystem, name in sorted(entries)[:_DISCOVERED_LIMIT]
    )


def _seed_key(seed: dict[str, str]) -> str:
    return f"{seed['ecosystem']}/{seed['name']}/{seed['id']}"


def _source_url(seed: dict[str, str]) -> str:
    return f"{_RAW_ROOT}/{_seed_key(seed)}.json"


def _clean_text(value: Any, limit: int = 2048) -> str | None:
    return value[:limit] if isinstance(value, str) and value else None


def _team_finder(document: dict[str, Any]) -> bool:
    credits = document.get("credits")
    if not isinstance(credits, list):
        return False
    for credit in credits:
        if not isinstance(credit, dict) or str(credit.get("type", "")).upper() != "FINDER":
            continue
        name = credit.get("name")
        if isinstance(name, str) and name.strip().casefold() in _TEAM_ALIASES:
            return True
    return False


def _report_ids(document: dict[str, Any]) -> list[str]:
    references = document.get("references")
    if not isinstance(references, list):
        return []
    result: list[str] = []
    for reference in references:
        if not isinstance(reference, dict) or reference.get("type") != "EVIDENCE":
            continue
        raw_url = reference.get("url")
        if not isinstance(raw_url, str):
            continue
        parsed = urlsplit(raw_url)
        if parsed.scheme != "https" or parsed.hostname not in _TRUSTED_EVIDENCE_HOSTS:
            continue
        match = re.fullmatch(r"/?report/([0-9a-fA-F-]{36})(?:\?.*)?", parsed.fragment)
        if not match:
            continue
        try:
            report_id = str(UUID(match.group(1)))
        except ValueError:
            continue
        if report_id not in result:
            result.append(report_id)
    return result


def _normalize_name(ecosystem: str, name: str) -> str:
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.casefold()


def _adapt(document: Any, seed: dict[str, str]) -> dict[str, Any] | None:
    if not isinstance(document, dict):
        return None
    if document.get("id") != seed["id"] or not _team_finder(document):
        return None
    affected = document.get("affected")
    if not isinstance(affected, list):
        return None
    package = None
    versions: list[str] = []
    for item in affected:
        if not isinstance(item, dict) or not isinstance(item.get("package"), dict):
            continue
        candidate = item["package"]
        ecosystem = str(candidate.get("ecosystem", "")).lower()
        name = candidate.get("name")
        if (
            ecosystem != seed["ecosystem"]
            or not isinstance(name, str)
            or _normalize_name(ecosystem, name) != _normalize_name(ecosystem, seed["name"])
        ):
            continue
        package = candidate
        raw_versions = item.get("versions")
        if isinstance(raw_versions, list):
            versions.extend(version for version in raw_versions if isinstance(version, str))
    if package is None:
        return None
    versions = list(dict.fromkeys(version for version in versions if len(version) <= 256))[:2000]
    path = quote(_seed_key(seed), safe="/") + ".json"
    return {
        "id": seed["id"],
        "ecosystem": seed["ecosystem"],
        "name": seed["name"],
        "versions": versions,
        "published_at": _clean_text(document.get("published")),
        "modified_at": _clean_text(document.get("modified")),
        "url": f"{_GITHUB_ROOT}/{path}",
        "report_ids": _report_ids(document),
        "withdrawn": bool(document.get("withdrawn")),
    }


# A read either fails (no file, network error, unparsable) or gives a document, which is
# our record or not. (record, read) keeps the two apart: a discovered id that names
# someone else is a check that worked, not a failure.
_Read = tuple[dict[str, Any] | None, bool]


def _read_offline(directory: Path, seed: dict[str, str]) -> _Read:
    path = directory / f"{seed['id']}.json"
    try:
        if path.is_symlink() or not path.is_file():
            return None, False
        if path.stat().st_size > _MAX_SOURCE_BYTES:
            return None, False
        raw = path.read_bytes()
        if len(raw) > _MAX_SOURCE_BYTES:
            return None, False
        document = json.loads(raw)
    except (OSError, ValueError, UnicodeDecodeError):
        return None, False
    return _adapt(document, seed), isinstance(document, dict)


def _read_remote(seed: dict[str, str]) -> _Read:
    request = Request(
        _source_url(seed), headers={"Accept": "application/json", "User-Agent": "Hyena-Dashboard"}
    )
    try:
        with urlopen(request, timeout=5) as response:
            raw = response.read(_MAX_SOURCE_BYTES + 1)
        if len(raw) > _MAX_SOURCE_BYTES:
            return None, False
        document = json.loads(raw)
    except (OSError, URLError, ValueError, UnicodeDecodeError):
        return None, False
    return _adapt(document, seed), isinstance(document, dict)


def _result(
    records: list[dict[str, Any]], succeeded: int, total: int, checked_at: str
) -> dict[str, Any]:
    status = "available" if succeeded == total else "partial" if succeeded else "unavailable"
    bounded_records = copy.deepcopy(records)
    result: dict[str, Any] = {
        "status": status,
        "checked_at": checked_at,
        "records": bounded_records,
    }
    changed = False
    while len(json.dumps(result, ensure_ascii=False).encode("utf-8")) > _MAX_RESULT_BYTES:
        if any(record["versions"] for record in bounded_records):
            for record in bounded_records:
                versions = record["versions"]
                if versions:
                    record["versions"] = versions[: len(versions) // 2]
            changed = True
        elif bounded_records:
            bounded_records.pop()
            changed = True
        else:
            return {"status": "unavailable", "checked_at": checked_at, "records": []}
        result["status"] = "partial" if changed else status
    return result


def _load(
    directory: Path | None,
    seeds: tuple[dict[str, str], ...],
    discovered_ids: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """Read every seed. An operator seed that is not ours counts against the status,
    as it always did: someone listed it on purpose. A discovered one does not -- OSV names
    every MAL id for a package, and most of those are other finders' records."""

    checked_at = datetime.now(UTC).isoformat()
    records: list[dict[str, Any]] = []
    succeeded = 0

    def count(seed: dict[str, str], outcome: _Read) -> None:
        nonlocal succeeded
        record, read = outcome
        if record is not None:
            records.append(record)
            succeeded += 1
        elif read and seed["id"] in discovered_ids:
            succeeded += 1

    if directory is not None:
        for seed in seeds:
            count(seed, _read_offline(directory, seed))
    else:
        with ThreadPoolExecutor(max_workers=4, thread_name_prefix="hyena-mal") as pool:
            futures = {pool.submit(_read_remote, seed): seed for seed in seeds}
            for future in as_completed(futures):
                try:
                    outcome = future.result()
                except Exception:
                    outcome = (None, False)
                count(futures[future], outcome)
    records.sort(key=lambda record: record["id"])
    return _result(records, succeeded, len(seeds), checked_at)


def _operator_sources() -> tuple[tuple[dict[str, str], ...] | None, str]:
    """Load a metadata-only operator source list; an invalid setting is an error."""
    configured = os.environ.get("HYENA_DASHBOARD_MAL_SOURCES_FILE")
    if not configured:
        return _SEEDS, "default"
    path = Path(configured).expanduser()
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > _MAX_CONFIG_BYTES:
            return None, f"invalid:{path.resolve()}"
        raw = path.read_bytes()
        if len(raw) > _MAX_CONFIG_BYTES:
            return None, f"invalid:{path.resolve()}"
        fingerprint = hashlib.sha256(raw).hexdigest()
        parsed = json.loads(raw)
    except (OSError, ValueError, UnicodeDecodeError):
        return None, f"invalid:{path.resolve()}"
    if not isinstance(parsed, list) or not 1 <= len(parsed) <= 32:
        return None, f"invalid:{path.resolve()}:{fingerprint}"
    sources: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for item in parsed:
        if not isinstance(item, dict) or set(item) != {"id", "ecosystem", "name"}:
            return None, f"invalid:{path.resolve()}:{fingerprint}"
        record_id, ecosystem, name = item["id"], item["ecosystem"], item["name"]
        if not all(isinstance(value, str) for value in (record_id, ecosystem, name)):
            return None, f"invalid:{path.resolve()}:{fingerprint}"
        ecosystem = ecosystem.lower()
        valid_name = (
            _NPM_NAME.fullmatch(name) is not None
            if ecosystem == "npm"
            else ecosystem == "pypi" and _PYPI_NAME.fullmatch(name) is not None
        )
        if (
            _MAL_ID.fullmatch(record_id) is None
            or ecosystem not in {"npm", "pypi"}
            or not valid_name
            or name in {".", ".."}
        ):
            return None, f"invalid:{path.resolve()}:{fingerprint}"
        identity = (record_id, ecosystem, name.casefold())
        if identity in seen:
            return None, f"invalid:{path.resolve()}:{fingerprint}"
        seen.add(identity)
        sources.append({"id": record_id, "ecosystem": ecosystem, "name": name})
    return tuple(sources), f"configured:{path.resolve()}:{fingerprint}"


def _stale_fallback(
    fresh: dict[str, Any], stale: dict[str, Any] | None, total: int
) -> tuple[dict[str, Any], bool]:
    failed = fresh["status"] != "available"
    if failed and stale is not None and stale.get("records"):
        fresh_ids = {record["id"] for record in fresh["records"]}
        merged = [
            *fresh["records"],
            *(row for row in stale["records"] if row["id"] not in fresh_ids),
        ]
        merged.sort(key=lambda record: record["id"])
        fresh = _result(merged, len(fresh_ids), total, fresh["checked_at"])
        fresh["status"] = "partial"
        fresh["stale"] = True
    return fresh, failed


def get_team_mal_records() -> dict[str, Any]:
    """Return only verified metadata for configured MAL records."""
    configured_dir = os.environ.get("HYENA_DASHBOARD_MAL_RECORDS_DIR")
    directory = Path(configured_dir).expanduser() if configured_dir else None
    seeds, source_fingerprint = _operator_sources()
    discovered = _discovered_sources() if discovery_enabled() else ()
    discovered_ids: frozenset[str] = frozenset()
    if seeds is not None and discovered:
        known = {(seed["id"], seed["ecosystem"]) for seed in seeds}
        extra = tuple(seed for seed in discovered if (seed["id"], seed["ecosystem"]) not in known)
        if extra:
            seeds = (*seeds, *extra)
            discovered_ids = frozenset(seed["id"] for seed in extra)
            digest = hashlib.sha256(json.dumps(extra, sort_keys=True).encode()).hexdigest()[:16]
            source_fingerprint = f"{source_fingerprint}+osv:{digest}"
    cache_key = (
        f"offline:{directory.resolve() if directory is not None else 'remote'}:{source_fingerprint}"
    )
    now = monotonic()
    with _CONDITION:
        cached = _CACHE.get(cache_key)
        if cached is not None and cached[0] > now:
            return copy.deepcopy(cached[1])
        while cache_key in _LOADING:
            _CONDITION.wait()
            cached = _CACHE.get(cache_key)
            if cached is not None and cached[0] > monotonic():
                return copy.deepcopy(cached[1])
        stale = copy.deepcopy(cached[1]) if cached is not None else None
        _LOADING.add(cache_key)

    checked_at = datetime.now(UTC).isoformat()
    total = len(seeds) if seeds is not None else 0
    fresh: dict[str, Any] = {"status": "unavailable", "checked_at": checked_at, "records": []}
    failed = True
    try:
        if seeds is not None:
            fresh = _load(directory, seeds, discovered_ids)
        fresh, failed = _stale_fallback(fresh, stale, total)
    except Exception:
        fresh, failed = _stale_fallback(fresh, stale, total)
    finally:
        ttl = _FAILURE_CACHE_SECONDS if failed else _CACHE_SECONDS
        with _CONDITION:
            _CACHE[cache_key] = (monotonic() + ttl, fresh)
            _LOADING.discard(cache_key)
            _CONDITION.notify_all()
    return copy.deepcopy(fresh)

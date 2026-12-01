"""Viewer over completed AnalysisReport JSON files.

Scans a reports directory (default ``data/reports``) that ``hyena-analyze run`` -- or
anything else calling ``hyena_orchestrator.analyze_artifact`` -- writes its output
into. It never writes a report and imports no collector/sast/dast/llm logic beyond the
shared ``AnalysisReport`` contract used to parse what's already on disk.

With administrator login (``HYENA_DASHBOARD_LOGIN=accounts``, see ``admin.py``) everyone
reads the reports, and signing in from a popup records human reviews and submission
drafts -- in the database, beside the reports.

Scale note: returning every report in full from ``/api/reports`` makes the response
grow with the report count, and holding both the parsed reports and their serialized
bytes for as long as the process runs exceeds a small container's memory. Continuous
operation only adds reports, so such an endpoint would have no ceiling at all.

What the process keeps in memory is now bounded by the number of reports rather than
by their contents:

* the cache holds one summary row per report plus a report-id-to-filename index. It
  never holds a parsed report or a full serialized payload;
* ``/api/reports`` is paginated (``limit``/``offset``) and reads only the page it
  returns from disk, so one request costs one page, not the whole directory;
* ``/api/reports/{report_id}`` reads that one file;
* ``/api/reports/summary`` retains the legacy response with cached gzip bytes;
* ``/api/dashboard/*`` returns server aggregates and bounded summary pages.

A lifespan worker warms one snapshot, then refreshes only when a reader requests
an index older than ``HYENA_DASHBOARD_REFRESH_MIN_SECONDS`` (90 seconds by default).
HTTP requests read the last snapshot and never scan the report directory in a running
server. Legacy JSON/gzip are built on demand.

Both listing endpoints still carry an ``ETag``, so a polling browser gets a 304 with
no body while nothing has changed.

The summary row carries what the dashboard's aggregation pages need -- risk score,
confidence, per-severity SAST counts, finding counts -- because those pages used to
compute them by downloading every finding. Individual findings are fetched for the
one report a person opened.
"""

from __future__ import annotations

import base64
import binascii
import copy
import gzip
import hashlib
import hmac
import json
import logging
import math
import os
import re
import sys
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable, Mapping
from concurrent.futures import Future
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime, timedelta
from itertools import chain
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import parse_qs
from uuid import UUID

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from hyena_contracts import AnalysisReport, HumanReviewOutcome
from hyena_contracts.observations import evidence_basis, review_priority, review_score
from hyena_pipeline.db import create_engine_from_url, session_factory
from hyena_pipeline.models import ReportReview
from pydantic import BaseModel
from sqlalchemy import select
from starlette.middleware.gzip import GZipMiddleware

from hyena_dashboard_api.admin import account_login_enabled, install_account_login
from hyena_dashboard_api.dast_context import report_dast_context
from hyena_dashboard_api.mal_registry import discover as discover_team_mal_ids
from hyena_dashboard_api.mal_registry import get_team_mal_records
from hyena_dashboard_api.queries import QueryIndex
from hyena_dashboard_api.registry import package_context
from hyena_dashboard_api.rule_source import keep_current_rule_source, report_rule_source

from .priority_view import PriorityView
from .published_views import LIST_FILTERS, OVERVIEW_FILTERS, PublishedViews
from .report_display import DisplayPending, ReportDisplay
from .report_projection import load_summary_report
from .request_timing import RequestTiming

DASHBOARD_DIR = Path(__file__).resolve().parents[3] / "dashboard"
CONFIRMED_OUTCOME = HumanReviewOutcome.CONFIRMED_MALICIOUS.value
# Review screens use bounded /api/dashboard queries and /api/reports/{id}.
DASHBOARD_HTML = DASHBOARD_DIR / "index.html"
DASHBOARD_ASSETS = DASHBOARD_DIR / "assets"
# The previous viewer, kept while the new screens settle.
DASHBOARD_LEGACY_HTML = DASHBOARD_DIR / "legacy.html"
DASHBOARD_LOGO = DASHBOARD_DIR / "logo.png"

DASHBOARD_USER_VARIABLE = "HYENA_DASHBOARD_USER"
DASHBOARD_PASSWORD_VARIABLE = "HYENA_DASHBOARD_PASSWORD"
DASHBOARD_PASSWORD_FILE_VARIABLE = "HYENA_DASHBOARD_PASSWORD_FILE"
# Serving without a password has one legitimate use -- a viewer on the machine that
# produced the reports -- and it has to be asked for. The runner already refuses to
# bind outward without a password, but the runner is not the only way this app starts:
# a container command or a process manager can call the factory directly, and then
# nothing has looked at the bind address. Requiring the opt-in here means an
# unauthenticated viewer is always a choice somebody made.
DASHBOARD_ANONYMOUS_VARIABLE = "HYENA_DASHBOARD_ALLOW_ANONYMOUS"


class DashboardConfigurationError(RuntimeError):
    """The viewer was asked to start in a shape that would expose the reports."""


def configured_credentials() -> tuple[str, str] | None:
    """The username and password the viewer requires, or None if it requires none.

    The password is read from a file by preference. A password on the command line
    or in a shell's history is a password that leaks; the file lives under ``data/``,
    which is excluded from Git for the same reason the artifacts are.
    """

    password_file = os.environ.get(DASHBOARD_PASSWORD_FILE_VARIABLE)
    password = os.environ.get(DASHBOARD_PASSWORD_VARIABLE)
    if password_file:
        password = Path(password_file).read_text(encoding="utf-8").strip()
    if not password:
        return None
    return os.environ.get(DASHBOARD_USER_VARIABLE, "hyena"), password


def _authorized(header: str | None, user: str, password: str) -> bool:
    if not header or not header.lower().startswith("basic "):
        return False
    try:
        decoded = base64.b64decode(header.split(" ", 1)[1], validate=True).decode("utf-8")
    except (binascii.Error, IndexError, UnicodeDecodeError):
        return False
    supplied_user, _, supplied_password = decoded.partition(":")
    # Both halves are compared in constant time, and both are always compared, so
    # a wrong username cannot be told from a wrong password by how long it took.
    user_ok = hmac.compare_digest(supplied_user, user)
    password_ok = hmac.compare_digest(supplied_password, password)
    return user_ok and password_ok


def _reports_root() -> Path:
    return Path(os.environ.get("HYENA_REPORTS_DIR", "data/reports")).resolve()


_SCAN_TIMINGS = threading.local()


def _directory_fingerprint(root: Path) -> tuple[tuple[str, int, int], ...]:
    """Identify the directory's current contents without opening any file.

    Name, size and modification time together change whenever a report is added,
    removed or rewritten, which is every way this directory is meant to change --
    it is only ever written by a completed analysis run.

    One directory pass lists the names. The calling thread's ``_SCAN_TIMINGS.last`` gets
    ``glob_ms`` for the listing and ``stat_ms`` for reading each file's size and time.
    """

    started = time.monotonic()
    with os.scandir(root) as listing:
        names = sorted(
            entry.name
            for entry in listing
            if entry.name.endswith((".json", ".json.gz")) and not entry.name.startswith(".")
        )
    listed = time.monotonic()
    plain = {name for name in names if name.endswith(".json")}
    entries = []
    for name in names:
        # A day-old report is compressed by the retention pass. If a restore wrote the
        # plain file back beside it, the plain one is the report.
        if name.endswith(".gz") and name.removesuffix(".gz") in plain:
            continue
        try:
            stat = (root / name).stat()
        except OSError:
            continue
        entries.append((name, stat.st_size, stat.st_mtime_ns))
    _SCAN_TIMINGS.last = {
        "glob_ms": (listed - started) * 1000,
        "stat_ms": (time.monotonic() - listed) * 1000,
    }
    return tuple(entries)


def _report_key(name: str) -> str:
    return name.removesuffix(".gz").removesuffix(".json")


_REPORT_MEMORY_LOCK = threading.RLock()
MAX_DETAIL_SOURCE_BYTES = 64 * 1024 * 1024
MAX_DETAIL_OBJECT_BYTES = 256 * 1024 * 1024


def _load_report(path: Path) -> AnalysisReport:
    """A report from disk, compressed or not."""

    # Reading bytes avoids a whole Unicode string plus Pydantic's UTF-8 copy.
    # Different files must not expand into large models concurrently.
    with _REPORT_MEMORY_LOCK:
        if path.name.endswith(".gz"):
            with gzip.open(path, "rb") as stream:
                source = stream.read(MAX_DETAIL_SOURCE_BYTES + 1)
        else:
            with path.open("rb") as stream:
                source = stream.read(MAX_DETAIL_SOURCE_BYTES + 1)
        if len(source) > MAX_DETAIL_SOURCE_BYTES:
            del source
            raise HTTPException(
                status_code=413,
                detail="Download the raw JSON to check large reports.",
            )
        document = None
        try:
            # Python's decoder raises a recoverable MemoryError; expanding an unbounded
            # JSON trace inside the native validator can abort a worker before that.
            document = json.loads(source)
            source = b""
            if _retained_size(document, MAX_DETAIL_OBJECT_BYTES) > MAX_DETAIL_OBJECT_BYTES:
                del document
                raise HTTPException(status_code=413, detail="Check large reports in the raw JSON.")
            return AnalysisReport.model_validate(document)
        except MemoryError:
            document = None
            del source
        # Raise outside the handler so an exhausted decoder's traceback cannot retain
        # the entire input through the HTTP exception's implicit context.
        raise HTTPException(status_code=413, detail="Check large reports in the raw JSON.")


DETAIL_CACHE_ENTRIES_VARIABLE = "HYENA_DASHBOARD_DETAIL_CACHE_ENTRIES"
DETAIL_CACHE_MB_VARIABLE = "HYENA_DASHBOARD_DETAIL_CACHE_MB"


def _environment_number(name: str, default: int) -> int:
    try:
        return max(0, int(os.environ.get(name, "").strip() or default))
    except ValueError:
        return default


def _retained_size(value: Any, limit: int) -> int:
    """Bounded, conservative accounting for an acyclic validated JSON model.

    Shared objects are deliberately counted more than once. Stop at the budget, without
    allocating a set containing the identity of every object in a huge report.
    """
    total = 0
    stack = [iter((value,))]
    while stack:
        try:
            item = next(stack[-1])
        except StopIteration:
            stack.pop()
            continue
        total += sys.getsizeof(item)
        if total > limit:
            break
        if isinstance(item, BaseModel):
            stack.append(iter((item.__dict__, item.__pydantic_fields_set__)))
        elif isinstance(item, dict):
            stack.append(chain(item.keys(), item.values()))
        elif isinstance(item, (list, tuple, set, frozenset)):
            stack.append(iter(item))
    return total


class _ParsedReports:
    """The last few parsed reports, for the detail endpoints.

    Opening one report makes the browser ask for its rule source, DAST context, package
    context and the report itself, and each of those parsed the same multi-megabyte file
    again. An entry is valid only for the file's current (size, mtime); it is bounded by
    count and by a conservative estimate of Python object memory, reserving another model's
    size for its response dictionary. Compressed file sizes are not memory budgets.
    Concurrent readers share one load and one response dictionary. Callers only read them.
    """

    class Entry:
        __slots__ = ("_payload_flight", "_payload_lock", "model", "payload", "size")

        def __init__(self, model: AnalysisReport, size: int) -> None:
            self.model = model
            self.size = size
            self.payload: dict[str, Any] | None = None
            self._payload_lock = threading.Lock()
            self._payload_flight: Future[dict[str, Any]] | None = None

        def report(self) -> dict[str, Any]:
            with self._payload_lock:
                if self.payload is not None:
                    return self.payload
                flight = self._payload_flight
                leader = flight is None
                if flight is None:
                    flight = self._payload_flight = Future()
            if not leader:
                return flight.result()
            try:
                # The summary row's derived field, so opening a report does not lose it.
                with _REPORT_MEMORY_LOCK:
                    payload = self.model.model_dump(mode="json")
                    payload["evidence_basis"] = evidence_basis(self.model)
                self.payload = payload
                flight.set_result(payload)
                return payload
            except BaseException as exc:
                flight.set_exception(exc)
                raise
            finally:
                with self._payload_lock:
                    self._payload_flight = None

    def __init__(self) -> None:
        self._entries: OrderedDict[tuple[str, int, int], _ParsedReports.Entry] = OrderedDict()
        self._inflight: dict[tuple[str, int, int], Future[_ParsedReports.Entry]] = {}
        self._bytes = 0
        self._lock = threading.Lock()
        self._generation = 0

    def entry(self, path: Path) -> _ParsedReports.Entry:
        stat = path.stat()
        key = (str(path), stat.st_size, stat.st_mtime_ns)
        previous_key = None
        with self._lock:
            found = self._entries.get(key)
            if found is not None:
                self._entries.move_to_end(key)
                return found
            flight = self._inflight.get(key)
            leader = flight is None
            if flight is None:
                previous_key = next((k for k in self._entries if k[0] == key[0]), None)
                flight = self._inflight[key] = Future()
            generation = self._generation
        if not leader:
            return flight.result()
        try:
            limit_entries = _environment_number(DETAIL_CACHE_ENTRIES_VARIABLE, 16)
            limit_bytes = _environment_number(DETAIL_CACHE_MB_VARIABLE, 128) * 1024 * 1024
            model = _load_report(path)
            try:
                weight = 2 * _retained_size(model, limit_bytes // 2)
            except MemoryError:
                weight = limit_bytes + 1  # An optional cache must not reject the loaded model.
            entry = _ParsedReports.Entry(model, weight)
            # A load of an old revision must not replace a newer cached revision. File IO
            # stays outside the shared lock, including this check after parsing.
            try:
                current = path.stat()
            except OSError:
                current = None  # Retention may have renamed a report we already read.
            if (
                limit_entries > 0
                and entry.size <= limit_bytes
                and current is not None
                and (current.st_size, current.st_mtime_ns) == key[1:]
            ):
                with self._lock:
                    old_keys = [k for k in self._entries if k[0] == key[0]]
                    if generation == self._generation and all(k == previous_key for k in old_keys):
                        # A newer load can publish between the stat check and this lock.
                        # Only replace the revision that was cached when this load began.
                        for old in old_keys:
                            self._bytes -= self._entries.pop(old).size
                        self._entries[key] = entry
                        self._bytes += entry.size
                        while len(self._entries) > limit_entries or self._bytes > limit_bytes:
                            _, evicted = self._entries.popitem(last=False)
                            self._bytes -= evicted.size
            flight.set_result(entry)
            return entry
        except BaseException as exc:
            # Publication can fail too (notably under the address-space cap). Every
            # follower receives that failure and the next request can try again.
            flight.set_exception(exc)
            raise
        finally:
            with self._lock:
                if self._inflight.get(key) is flight:
                    self._inflight.pop(key)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._bytes = 0
            self._generation += 1
            self._inflight.clear()


_PARSED_REPORTS = _ParsedReports()


def _summary_cache_path() -> Path | None:
    value = os.environ.get("HYENA_DASHBOARD_SUMMARY_CACHE", "").strip()
    return Path(value) if value else None


# A directory this large is re-listed at most this often. Listing and serialising every
# summary on each five-second poll is what a month of reports cannot afford.
LARGE_DIRECTORY = 1_000
LARGE_DIRECTORY_REFRESH_SECONDS = 30.0
# How often the summaries are written out for the next start.
SUMMARY_CACHE_WRITE_SECONDS = 600.0
BACKGROUND_REFRESH_SECONDS = 10.0
# Above this share of rows in the delta the index is rebuilt from scratch.
INCREMENTAL_MAX_FRACTION = 0.05
REFRESH_MIN_SECONDS_VARIABLE = "HYENA_DASHBOARD_REFRESH_MIN_SECONDS"
REFRESH_MIN_SECONDS_DEFAULT = 90.0


def refresh_min_seconds() -> float:
    """Least time between two background refresh starts; 0 keeps the old cadence."""

    try:
        value = float(os.environ.get(REFRESH_MIN_SECONDS_VARIABLE, REFRESH_MIN_SECONDS_DEFAULT))
    except ValueError:
        return REFRESH_MIN_SECONDS_DEFAULT
    return value if math.isfinite(value) and value >= 0 else REFRESH_MIN_SECONDS_DEFAULT


# What a summary row is computed from. Change it whenever `_summary_row` gains a field or
# computes one differently: rows cached under another value are read again on start.
#
# Checking for one known field is not enough: a start-up cache that only looks for one new
# field keeps older rows that lack the others, so suspicious reports reach the review queue
# with no priority or with priorities from before a value was added.
# `review_priority` sorts a suspicious verdict the model itself doubts last
# (hyena_contracts.observations). Same fields, values computed differently.
# A suspicious verdict with only low static findings and a sandbox summary
# below medium sorts last too. Same fields again.
# "low" now means outside the review queue (hyena_contracts.observations
# `review_queue_reasons`), and `review_score` orders the queue. The summary projection also
# keeps the probe phase and the sandbox summary grade it dropped before. Rows of the
# previous version lack only `review_score`, which the queries read as 0.
SUMMARY_ROW_VERSION = "2026-10-08.review-queue-gate"
# Earlier row versions whose rows carry every field the current queries read (values were
# computed differently, not missing). A cache written in one of these is served while the
# index is rebuilt instead of answering 503 for the whole rebuild, which can take over an
# hour on a large archive. A bump that adds or renames a field must not list the
# version before it here.
STALE_SERVABLE_ROW_VERSIONS = frozenset(
    {
        "2026-09-27.discovery-insights",
        "2026-10-02.display-delivery",
        "2026-10-03.review-doubt-last",
        "2026-10-04.review-low-findings-last",
    }
)


SAST_SEVERITY_BUCKETS = ("critical", "high", "medium", "low")

# The dashboard lists at most this many rows per page when it asks for full reports.
DEFAULT_PAGE_SIZE = 50
MAX_PAGE_SIZE = 200

# A page of full reports is read, validated and serialised in memory, up to
# `MAX_PAGE_SIZE` reports of up to tens of megabytes each. A client paging through it every
# few seconds with filters this endpoint does not have makes overlapping pages pile up in
# memory and can exhaust the host.
# One page is built at a time; a request that cannot start within the wait is told to
# come back rather than queued behind the others.
REPORT_PAGE_PARAMETERS = frozenset({"limit", "offset"})
REPORT_PAGE_WAIT_SECONDS = 5.0
REPORT_PAGE_RETRY_AFTER = "5"

# Dashboard queries scan every summary row and one takes seconds. Queued behind one lock,
# every waiter holds a worker thread, and once those are gone even the page and the icon
# cannot be served. At most this many computations run at a time; a request that
# cannot start one within the wait is told to come back. Cached answers never wait.
QUERY_CONCURRENCY_VARIABLE = "DASHBOARD_QUERY_CONCURRENCY"
QUERY_CONCURRENCY_DEFAULT = 2
QUERY_WAIT_SECONDS = 5.0
QUERY_RETRY_AFTER = "5"
# Saved reviews are read from the database at most this often, and at once after a save made
# through this app.
REVIEW_CACHE_SECONDS = 3.0


def _severity_counts(signals: Iterable[Any]) -> dict[str, int]:
    """Per-severity SAST counts, with anything unrecognised counted as ``low``.

    The dashboard used to bucket every signal itself, which meant downloading every
    finding to draw four numbers. The bucketing is the same one it applied, kept here
    so the numbers do not move.
    """

    counts: dict[str, int] = dict.fromkeys(SAST_SEVERITY_BUCKETS, 0)
    for signal in signals:
        severity = str(getattr(signal, "severity", "") or "").lower()
        counts[severity if severity in counts else "low"] += 1
    return counts


class _RevalidatedStaticFiles(StaticFiles):
    """Scripts a browser must check before reusing.

    Without a caching header a browser reuses a script on its own heuristic, so after
    an update it can pair a new API with an old adapter. ``no-cache`` still lets it keep the file:
    an unchanged one comes back as a bodiless 304 against its ETag.
    """

    def file_response(self, *args: Any, **kwargs: Any) -> Response:
        response = super().file_response(*args, **kwargs)
        path = str(args[0] if args else kwargs.get("full_path", ""))
        scope = args[2] if len(args) > 2 else kwargs.get("scope", {})
        version = parse_qs(scope.get("query_string", b"").decode()).get("v", [None])[0]
        versioned = path.endswith((".js", ".css")) and version == _asset_version(Path(path))
        if path.endswith(".woff2") or versioned:
            # The font never changes under the same name and is large relative to the rest
            # of the page. Kept, not revalidated.
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        else:
            response.headers["Cache-Control"] = "no-cache"
        return response


SUMMARY_LIMITATION_MAX_CHARS = 300
SUMMARY_LIMITATION_MAX_COUNT = 10


def _capped(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


SUMMARY_REASON_MAX_CHARS = 180
_MODEL_RATIONALE_MARKER = " Model rationale:"


def _short_reason(rationale: str) -> str | None:
    """One line saying why, for a list row.

    A verified rule writes its own sentence before the model's, and that sentence is
    the reason the label stands, so it is the one kept. Otherwise the model's first
    sentence. Capped, so the summary still grows with the number of reports only.
    """

    text = " ".join(rationale.split())
    if not text:
        return None
    head, marker, _ = text.partition(_MODEL_RATIONALE_MARKER)
    if not marker:
        sentence_end = text.find(". ")
        head = text[: sentence_end + 1] if sentence_end >= 0 else text
    return _capped(head.strip(), SUMMARY_REASON_MAX_CHARS)


def _producer_label(bundle: Any) -> str | None:
    """Which analyser, at which version, produced the observations.

    The review screens only call two reports of the same file "earlier" and "latest"
    when this matches -- a newer analyser version is a different observation, not a
    repeat of the same one.
    """

    producer = getattr(bundle, "producer", None)
    if producer is None:
        return None
    label = f"{producer.name} {producer.version}"
    return f"{label} · {producer.config_hash[:12]}" if producer.config_hash else label


def _summary_row(report: AnalysisReport) -> dict[str, Any]:
    """One row per report: what a list or an aggregate needs, and nothing else.

    Everything here is either a scalar or a fixed-size count, so the response grows
    with the number of reports and not with what any of them found.
    """

    sast_signals = report.sast_signals.signals
    dast_signals = report.dast_signals.signals
    summary_signal = next(
        (signal for signal in sast_signals if signal.signal_type == "sast-summary"), None
    )
    verdict_hint = None
    if summary_signal is not None and isinstance(summary_signal.payload, Mapping):
        hint = summary_signal.payload.get("verdict_hint")
        verdict_hint = str(hint) if hint is not None else None

    return {
        "report_id": str(report.report_id),
        "created_at": (
            report.created_at.isoformat() if "created_at" in report.model_fields_set else None
        ),
        "ecosystem": report.artifact.package.ecosystem.value,
        "name": report.artifact.package.name,
        "version": report.artifact.package.version,
        # Identity of the exact analysed file: the review screens group a package's
        # reports by version and archive, and a list has to show which file it was.
        "filename": report.artifact.filename,
        "sha256": report.artifact.sha256,
        "collected_at": (
            report.artifact.collected_at.isoformat() if report.artifact.collected_at else None
        ),
        "published_at": (
            report.artifact.published_at.isoformat() if report.artifact.published_at else None
        ),
        "verdict_at": (
            report.final_verdict.created_at.isoformat()
            if "created_at" in report.final_verdict.model_fields_set
            else None
        ),
        "is_live_collection": (
            not report.artifact.metadata.get("dashboard_sample")
            and report.artifact.source_event_id.startswith(("npm-seq-", "pypi-rss-"))
        ),
        "review_status": report.human_review_status.value,
        "review_outcome": (
            report.human_review_outcome.value if report.human_review_outcome else None
        ),
        "raw_label": report.raw_llm_verdict.label.value,
        "raw_risk_score": report.raw_llm_verdict.risk_score,
        "raw_confidence": report.raw_llm_verdict.confidence,
        "final_label": report.final_verdict.label.value,
        "risk_score": report.final_verdict.risk_score,
        "confidence": report.final_verdict.confidence,
        "final_reason": _short_reason(report.final_verdict.rationale),
        # For insufficient_evidence only: nothing observed, or weak signals held for review.
        "evidence_basis": evidence_basis(report),
        # Which open finding a reviewer should look at first; ordering only.
        "review_priority": review_priority(report),
        "review_score": review_score(report),
        "sast_outcome": report.sast_signals.outcome.value,
        "sast_signal_count": len(sast_signals),
        "sast_finding_count": sum(
            1 for signal in sast_signals if signal.signal_type != "sast-summary"
        ),
        "sast_severity_counts": _severity_counts(sast_signals),
        "sast_verdict_hint": verdict_hint,
        "dast_outcome": report.dast_signals.outcome.value,
        "dast_error": report.dast_signals.error,
        "dast_finding_count": sum(
            1 for signal in dast_signals if signal.signal_type != "dast-summary"
        ),
        "dast_profile": _producer_label(report.dast_signals),
        # A reviewer triages on these before opening anything. A report writes one or
        # two short lines; the caps keep a runaway one from growing the summary.
        "limitations": [
            _capped(item, SUMMARY_LIMITATION_MAX_CHARS)
            for item in report.limitations[:SUMMARY_LIMITATION_MAX_COUNT]
        ],
        "error_stages": sorted(report.errors),
        "total_processing_seconds": report.total_processing_seconds,
    }


class _SummaryEncoding:
    """Lazy legacy representations, shared by readers of one summary revision."""

    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self._rows = rows
        self._plain: bytes | None = None
        self._gzip: bytes | None = None
        self._lock = threading.Lock()

    def payload(self, *, compressed: bool = False) -> bytes:
        # Even simultaneous legacy clients serialize/compress a revision only once.
        with self._lock:
            if self._plain is None:
                started = time.monotonic()
                self._plain = json.dumps(
                    self._rows, ensure_ascii=False, separators=(",", ":")
                ).encode("utf-8")
                logging.getLogger(__name__).info(
                    "summary_build_ms=%.1f response_bytes=%d",
                    (time.monotonic() - started) * 1000,
                    len(self._plain),
                )
            if not compressed:
                return self._plain
            if self._gzip is None:
                started = time.monotonic()
                self._gzip = gzip.compress(self._plain, compresslevel=6, mtime=0)
                logging.getLogger(__name__).info(
                    "gzip_build_ms=%.1f response_bytes=%d",
                    (time.monotonic() - started) * 1000,
                    len(self._gzip),
                )
            return self._gzip


class _StaleIndexHeader:
    """Mark API answers built from an earlier row version while the index is rebuilt.

    A plain ASGI wrapper that only adds a header when the response starts, so streamed
    bodies are untouched. Counts can differ slightly from the rebuilt index.
    """

    def __init__(self, app: Any, is_stale: Callable[[], bool]) -> None:
        self.app, self.is_stale = app, is_stale

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or not str(scope.get("path", "")).startswith("/api/"):
            await self.app(scope, receive, send)
            return

        async def marked(message: Any) -> None:
            if message.get("type") == "http.response.start" and self.is_stale():
                message = {
                    **message,
                    "headers": [*message.get("headers", []), (b"x-hyena-index", b"rebuilding")],
                }
            await send(message)

        await self.app(scope, receive, marked)


class _ReportCache:
    """Summary rows and a report-id index for one directory state.

    Deliberately does not keep parsed reports or a serialized full payload: those are
    what made the process grow with the size of every finding in the directory.
    """

    def __init__(self) -> None:
        self._fingerprint: tuple[tuple[str, int, int], ...] | None = None
        self._root: Path | None = None
        # File name -> (size, mtime_ns, created timestamp, summary row). Kept between
        # refreshes so a new report costs one parse, not one parse per report on disk.
        self._entries: dict[str, tuple[int, int, float, dict[str, Any]]] = {}
        self._checked_at = 0.0
        self._written_at = 0.0
        self._names: list[str] = []
        self._filenames: dict[str, str] = {}
        self._summary_rows: list[dict[str, Any]] = []
        self._summary_etag: str = ""
        self._encoding = _SummaryEncoding(self._summary_rows)
        self.index = QueryIndex([])
        # Rows restored from an earlier compatible row version: shown, never reused.
        self.stale = False

    def _reset(self, root: Path, fingerprint: tuple[tuple[str, int, int], ...]) -> None:
        self._root, self._fingerprint = root, fingerprint
        self.stale = False
        self._entries = {}
        self._names = []
        self._filenames = {}
        self._summary_rows = []
        self._summary_etag = ""
        self._encoding = _SummaryEncoding(self._summary_rows)
        self.index = QueryIndex([])

    def restore(self) -> float | None:
        """Publish the last persisted snapshot before catching up with new files.

        The file is derived data written atomically by a previous process. Its age is
        preserved; background validation still checks every file stamp before replacing it.
        """
        root = _reports_root()
        if not root.is_dir():
            return None
        entries = self._read_summary_cache(root)
        stale = False
        if not entries:
            entries = self._read_summary_cache(root, accept=STALE_SERVABLE_ROW_VERSIONS)
            stale = bool(entries)
        if not entries:
            return None
        path = _summary_cache_path()
        assert path is not None
        written_at = path.stat().st_mtime
        rows = sorted(entries.items(), key=lambda item: item[1][2], reverse=True)
        self._root = root
        self._entries = entries
        self._names = [name for name, _ in rows]
        self._filenames = {entry[3]["report_id"]: name for name, entry in rows}
        self._summary_rows = [entry[3] for _, entry in rows]
        self._encoding = _SummaryEncoding(self._summary_rows)
        self.index = QueryIndex(self._summary_rows)
        self.stale = stale
        # Distinct from a validated live snapshot, including across process restarts.
        revision = hashlib.sha256(f"restored:{root}:{path.stat().st_mtime_ns}".encode()).hexdigest()
        self._summary_etag = f'"{revision[:32]}"'
        return max(0.0, time.time() - written_at)

    def refresh(self, *, force: bool = False) -> None:
        root = _reports_root()
        if not root.is_dir():
            self._reset(root, ())
            return
        now = time.monotonic()
        if (
            not force
            and root == self._root
            and len(self._entries) >= LARGE_DIRECTORY
            and now - self._checked_at < LARGE_DIRECTORY_REFRESH_SECONDS
        ):
            return
        self._checked_at = now
        self._refresh_phase = "directory_scan"
        self._refresh_file_bytes = 0
        fingerprint = _directory_fingerprint(root)
        phases: dict[str, float] = dict(getattr(_SCAN_TIMINGS, "last", {}))
        if root == self._root and fingerprint == self._fingerprint:
            return

        self._refresh_phase = "read_summary_cache"
        # Stale rows were only for showing something while this pass runs; every report is
        # summarized again under the current row version.
        previous = (
            self._entries
            if root == self._root and not self.stale
            else self._read_summary_cache(root)
        )
        parse_started = time.monotonic()
        by_key = {_report_key(name): (name, entry) for name, entry in previous.items()}
        entries: dict[str, tuple[int, int, float, dict[str, Any]]] = {}
        parsed = 0
        delta_ids: set[str] = set()  # Report ids whose row was added, replaced or removed.
        reused_ids: set[str] = set()  # Rows kept under a new file name (retention rename).
        for name, size, mtime in fingerprint:
            known = previous.get(name)
            if known is not None and known[0] == size and known[1] == mtime:
                entries[name] = known
                continue
            # The retention pass compresses a report in place and keeps its mtime, so
            # the same report under its new name is not read again.
            renamed = by_key.get(_report_key(name))
            if renamed is not None and renamed[0] != name and renamed[1][1] == mtime:
                entries[name] = (size, mtime, renamed[1][2], renamed[1][3])
                reused_ids.add(renamed[1][3]["report_id"])
                continue
            self._refresh_phase = "parse_report"
            self._refresh_file_bytes = size
            try:
                if size > 8 * 1024 * 1024 or name.endswith(".gz"):
                    report, summary_counts = load_summary_report(root / name)
                else:
                    try:
                        report, summary_counts = _load_report(root / name), {}
                    except HTTPException as exc:
                        if exc.status_code != 413:
                            raise
                        report, summary_counts = load_summary_report(root / name)
            except (OSError, ValueError, EOFError):
                if known is not None:
                    raise  # Keep the last published revision if an existing file is unreadable.
                continue
            self._refresh_phase = "summarize_report"
            try:
                row = _summary_row(report)
                row.update(summary_counts)
                entries[name] = (size, mtime, report.created_at.timestamp(), row)
            finally:
                # Do not keep this large model alive while parsing the next report or
                # rebuilding the index. Summary rows contain only independent scalars.
                del report
            delta_ids.add(row["report_id"])
            if known is not None:
                delta_ids.add(known[3]["report_id"])
            parsed += 1
        delta_ids |= {
            known[3]["report_id"] for name, known in previous.items() if name not in entries
        } - reused_ids
        phases["parse_ms"] = (time.monotonic() - parse_started) * 1000
        self._refresh_phase = "build_index"
        self._refresh_file_bytes = 0
        rows = sorted(entries.items(), key=lambda item: item[1][2], reverse=True)

        summary_rows = [entry[3] for _, entry in rows]
        diff_started = time.monotonic()
        changed = summary_rows != self._summary_rows
        phases["diff_ms"] = (time.monotonic() - diff_started) * 1000
        index_started = time.monotonic()
        mode = "incremental"
        index = self.index
        if changed:
            index_delta = None
            if (
                root == self._root
                and not self.stale
                and self.index.rows
                and delta_ids
                and len(delta_ids) <= len(summary_rows) * INCREMENTAL_MAX_FRACTION
            ):
                index_delta = self.index.updated(summary_rows, delta_ids)
            if index_delta is None:
                mode = "full"
                index = QueryIndex(summary_rows)
            else:
                index = index_delta
            self._refresh_phase = "warm_active_queries"
            index.warm_from(self.index)
        phases["index_ms"] = (time.monotonic() - index_started) * 1000
        self._refresh_phase = "index_metadata"
        encode_started = time.monotonic()
        encoding = _SummaryEncoding(summary_rows) if changed else self._encoding
        phases["encode_ms"] = (time.monotonic() - encode_started) * 1000
        etag_started = time.monotonic()
        # A validator does not require serializing the body. File stamps already
        # govern report parsing; normalize retention renames so gzip alone keeps it.
        etag = self._summary_etag
        if changed or not etag:
            digest = hashlib.sha256(f"{root}:{SUMMARY_ROW_VERSION}".encode())
            for name, entry in rows:
                digest.update(f"\0{_report_key(name)}:{entry[1]}".encode())
            etag = f'"{digest.hexdigest()[:32]}"'
        phases["etag_ms"] = (time.monotonic() - etag_started) * 1000

        self._refresh_phase = "publish_index"
        self._root, self._fingerprint = root, fingerprint
        self._entries = entries
        self._names = [name for name, _ in rows]
        self._filenames = {entry[3]["report_id"]: name for name, entry in rows}
        self._summary_rows = summary_rows
        self._encoding = encoding
        self.index = index
        self.stale = False
        logging.getLogger(__name__).info(
            "index_refresh_ms=%.1f parsed_reports=%d glob_ms=%.1f stat_ms=%.1f parse_ms=%.1f "
            "diff_ms=%.1f index_ms=%.1f encode_ms=%.1f etag_ms=%.1f delta_rows=%d mode=%s",
            (time.monotonic() - now) * 1000,
            parsed,
            *(
                phases.get(name, 0.0)
                for name in (
                    "glob_ms",
                    "stat_ms",
                    "parse_ms",
                    "diff_ms",
                    "index_ms",
                    "encode_ms",
                    "etag_ms",
                )
            ),
            len(delta_ids),
            mode if changed else "unchanged",
        )
        self._summary_etag = etag
        if parsed and now - self._written_at >= SUMMARY_CACHE_WRITE_SECONDS:
            # Persistence only speeds up a future restart. A failed write must neither
            # discard this complete snapshot nor retry on every subsequent refresh.
            self._written_at = now
            try:
                self._write_summary_cache(root, entries)
            except Exception as exc:
                logging.getLogger(__name__).warning(
                    "dashboard summary cache write failed: %s", type(exc).__name__
                )

    @staticmethod
    def _read_summary_cache(
        root: Path, *, accept: frozenset[str] = frozenset()
    ) -> dict[str, tuple[int, int, float, dict[str, Any]]]:
        """Summaries a previous process wrote, so a restart does not re-read every report.

        Each entry is trusted only for a file whose size and mtime still match; anything
        else is read again. ``accept`` names earlier row versions to read instead of the
        current one (see STALE_SERVABLE_ROW_VERSIONS); without it only the current one.
        """

        path = _summary_cache_path()
        if path is None:
            return {}
        try:
            stored = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        if not isinstance(stored, dict) or stored.get("root") != str(root):
            return {}
        if stored.get("row_version") not in (accept or {SUMMARY_ROW_VERSION}):
            return {}
        found: dict[str, tuple[int, int, float, dict[str, Any]]] = {}
        stored_entries = stored.get("entries")
        if not isinstance(stored_entries, dict):
            return {}
        for name, value in stored_entries.items():
            if (
                isinstance(value, list)
                and len(value) == 4
                and isinstance(value[3], dict)
                and "report_id" in value[3]
                # Rows written before a field existed are read again, not served without it.
                and "evidence_basis" in value[3]
            ):
                try:
                    found[str(name)] = (int(value[0]), int(value[1]), float(value[2]), value[3])
                except (ValueError, TypeError, OverflowError):
                    continue
        return found

    @staticmethod
    def _write_summary_cache(
        root: Path, entries: dict[str, tuple[int, int, float, dict[str, Any]]]
    ) -> None:
        path = _summary_cache_path()
        if path is None:
            return
        scratch = path.with_name(f".{path.name}.tmp")
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with scratch.open("w", encoding="utf-8") as stream:
                # Keep the C encoder's throughput, bounded to one summary at a time.
                # Tuples encode as arrays without a copied entry map or one giant string.
                encoder = json.JSONEncoder(ensure_ascii=False, separators=(",", ":"))
                header = encoder.encode({"root": str(root), "row_version": SUMMARY_ROW_VERSION})
                stream.write(header[:-1] + ',"entries":{')
                for i, (name, entry) in enumerate(entries.items()):
                    if i:
                        stream.write(",")
                    stream.write(encoder.encode(name))
                    stream.write(":")
                    stream.write(encoder.encode(entry))
                stream.write("}}")
            os.replace(scratch, path)
        finally:
            # Keep the previous cache on any failed encoding/write/replace. Cleanup must
            # not mask the original exception or reject an otherwise usable snapshot.
            with suppress(OSError):
                scratch.unlink(missing_ok=True)

    @property
    def root(self) -> Path | None:
        return self._root

    @property
    def total(self) -> int:
        return len(self._names)

    @property
    def summary_rows(self) -> list[dict[str, Any]]:
        return self._summary_rows

    @property
    def summary_payload(self) -> bytes:
        return self._encoding.payload()

    @property
    def summary_gzip(self) -> bytes:
        return self._encoding.payload(compressed=True)

    @property
    def summary_etag(self) -> str:
        return self._summary_etag

    @property
    def listing_etag(self) -> str:
        """Identifies the directory state a paginated page was cut from."""

        return self._summary_etag

    def page(self, offset: int, limit: int) -> list[dict[str, Any]]:
        """Read one page of full reports from disk, newest first."""

        if self._root is None:
            return []
        page: list[dict[str, Any]] = []
        for name in self._names[offset : offset + limit]:
            try:
                report = _load_report(self._root / name)
            except (OSError, ValueError, EOFError):
                continue
            page.append(report.model_dump(mode="json"))
        return page

    def report(self, report_id: str) -> dict[str, Any] | None:
        entry = self._entry(report_id)
        if entry is None:
            return None
        return entry.report()

    def load(self, report_id: str) -> AnalysisReport | None:
        entry = self._entry(report_id)
        return None if entry is None else entry.model

    def _entry(self, report_id: str) -> _ParsedReports.Entry | None:
        path = self.report_path(report_id)
        if path is None:
            return None
        try:
            entry = _PARSED_REPORTS.entry(path)
            return entry if str(entry.model.report_id) == report_id else None
        except (OSError, ValueError, EOFError):
            return None

    def report_path(self, report_id: str) -> Path | None:
        try:
            if str(UUID(report_id)) != report_id:
                return None
        except ValueError:
            return None
        name = self._filenames.get(report_id)
        root = self._root or _reports_root()
        if name is None:
            # UUID file lookup covers new reports before the next index refresh.
            name = f"{report_id}.json"
            if not (root / name).is_file():
                name += ".gz"
        path = root / name
        return path if path.is_file() and not path.is_symlink() else None

    def download_path(self, report_id: str) -> Path | None:
        """Only stream the revision already validated for the published snapshot."""
        name = self._filenames.get(report_id)
        known = self._entries.get(name or "")
        path = self.report_path(report_id) if known is not None else None
        if path is None or known is None:
            return None
        try:
            stat = path.stat()
        except OSError:
            return None
        return path if (stat.st_size, stat.st_mtime_ns) == known[:2] else None


def _matches_etag(header: str | None, etag: str) -> bool:
    """Whether an If-None-Match header names ``etag`` (weak comparison, as for a GET)."""

    if not header:
        return False
    bare = etag.removeprefix("W/")
    return any(
        candidate.strip() == "*" or candidate.strip().removeprefix("W/") == bare
        for candidate in header.split(",")
    )


_STATIC_BYTES: dict[Path, tuple[int, int, bytes]] = {}
_ASSET_VERSIONS: dict[Path, tuple[int, int, str]] = {}


def _static_bytes(path: Path) -> bytes:
    """A small file served often, read again only when it changes."""

    stat = path.stat()
    cached = _STATIC_BYTES.get(path)
    if cached is not None and cached[:2] == (stat.st_size, stat.st_mtime_ns):
        return cached[2]
    content = path.read_bytes()
    _STATIC_BYTES[path] = (stat.st_size, stat.st_mtime_ns, content)
    return content


def _asset_version(path: Path) -> str:
    stat = path.stat()
    cached = _ASSET_VERSIONS.get(path)
    if cached is not None and cached[:2] == (stat.st_size, stat.st_mtime_ns):
        return cached[2]
    digest = hashlib.sha256(_static_bytes(path)).hexdigest()[:12]
    _ASSET_VERSIONS[path] = stat.st_size, stat.st_mtime_ns, digest
    return digest


def _versioned_html(template: bytes) -> bytes:
    versions = {
        path.relative_to(DASHBOARD_ASSETS).as_posix(): _asset_version(path)
        for extension in ("*.js", "*.css")
        for path in DASHBOARD_ASSETS.rglob(extension)
    }
    text = re.sub(
        r'((?:src|href)="assets/)([^"?]+\.(?:js|css))"',
        lambda match: match[1] + match[2] + "?v=" + versions[match[2]] + '"',
        template.decode(),
    )
    data = json.dumps(versions, separators=(",", ":")).replace("<", "\\u003c")
    return text.replace(
        '<script id="hyena-asset-versions" type="application/json">{}</script>',
        '<script id="hyena-asset-versions" type="application/json">' + data + "</script>",
    ).encode()


DASHBOARD_FAVICON = DASHBOARD_ASSETS / "brands" / "smile-hyena-mark.svg"


def anonymous_access_allowed() -> bool:
    return os.environ.get(DASHBOARD_ANONYMOUS_VARIABLE, "").strip() == "1"


# Below this a response is sent as is; compressing a few hundred bytes costs more than it saves.
GZIP_MINIMUM_BYTES = 1024


def next_refresh_at(started: float, now: float, minimum: float) -> float:
    """When the background worker may start its next refresh."""

    after = now + BACKGROUND_REFRESH_SECONDS
    return max(after, started + minimum) if minimum > 0 else after


def create_app() -> FastAPI:
    cache = _ReportCache()
    summary_path = _summary_cache_path()
    priority_view = PriorityView()
    report_display = ReportDisplay(
        summary_path.with_suffix(".report-views") if summary_path else None,
        lambda path: _PARSED_REPORTS.entry(path).model,
    )
    published = PublishedViews(
        summary_path.with_suffix(".public-views.json") if summary_path else None,
        SUMMARY_ROW_VERSION + ":" + str(_reports_root().resolve()),
    )
    published.set_template(_versioned_html(_static_bytes(DASHBOARD_HTML)))
    running = False
    ready = False
    checked_at = 0.0
    stop = threading.Event()
    refresh_requested = threading.Event()
    page_builds = threading.BoundedSemaphore(1)

    def refresh_snapshot() -> None:
        nonlocal cache, ready, checked_at
        candidate = cache
        try:
            candidate = copy.copy(cache)
            if ready and cache.total and not _reports_root().is_dir():
                raise OSError("report directory unavailable")
            candidate.refresh(force=True)
            review_rows, reviews_digest = saved_reviews()
            # Only here, off the request path: the packages people confirmed malicious, so
            # the MAL ids OpenSSF gives them show up without editing the operator list.
            discover_team_mal_ids(
                (row.get("ecosystem"), row.get("name"))
                for report_id, review in review_rows.items()
                if review[1] == CONFIRMED_OUTCOME
                and (row := candidate.index.by_id.get(report_id)) is not None
            )
            registry = get_team_mal_records()
            insights = candidate.index.registration_insights(
                OVERVIEW_FILTERS, review_rows, registry
            )
            overview = candidate.index.query(
                "overview",
                OVERVIEW_FILTERS,
                review_rows,
                1,
                max(3, insights["registrations"]["period_total"] or 0),
            )
            views = {
                "overview": {**overview, "insights": insights},
                "reports": candidate.index.query("reports", LIST_FILTERS, review_rows, 1, 10),
                "packages": candidate.index.query(
                    "packages", {**LIST_FILTERS, "group": "packages"}, review_rows, 1, 10
                ),
            }
            cache = candidate  # Readers keep the complete previous snapshot until here.
            ready = True
            checked_at = time.monotonic()
            published.publish(views, time.time(), reviews_digest)
            # Only compact, recently visible reports are prepared. Large files remain
            # demand-loaded and cannot hold up publication of the public landing.
            for row in views["reports"]["items"]:
                with suppress(OSError, ValueError):
                    path = candidate.download_path(row["report_id"])
                    if path is not None and path.stat().st_size <= 1024 * 1024:
                        entry = candidate._entries[path.name]
                        report_display.request(path, entry[:2], entry[3].get("evidence_basis"))
        except Exception as exc:
            if isinstance(exc, MemoryError):
                _PARSED_REPORTS.clear()
                cache.index.clear_query_caches()
            # Validation errors can embed report evidence. Log only the exception class.
            logging.getLogger(__name__).error(
                "dashboard index refresh failed: %s phase=%s input_bytes=%d",
                type(exc).__name__,
                getattr(candidate, "_refresh_phase", "initialize"),
                getattr(candidate, "_refresh_file_bytes", 0),
            )

    def _next_attempt(started: float) -> float:
        # The first load is never delayed; only the starts after it are spaced. Reviews are
        # a separate cache (forget_reviews), so a review write needs no refresh.
        return next_refresh_at(started, time.monotonic(), refresh_min_seconds())

    def refresh_loop() -> None:
        nonlocal cache, ready, checked_at
        try:
            restored = _ReportCache()
            age = restored.restore()
            if age is not None:
                cache = restored
                checked_at = time.monotonic() - age
                ready = True
                logging.getLogger(__name__).info(
                    "restored_summary_reports=%d snapshot_age_seconds=%.1f stale_row_version=%s",
                    restored.total,
                    age,
                    restored.stale,
                )
        except Exception as exc:
            logging.getLogger(__name__).warning(
                "dashboard saved snapshot unavailable: %s", type(exc).__name__
            )
        # Warm once at startup. No directory scans, index rebuilds or persistence
        # writes while idle. All readers share this one worker and rate limit.
        started = time.monotonic()
        refresh_snapshot()
        refresh_requested.clear()
        next_attempt = _next_attempt(started)
        while not stop.is_set():
            refresh_requested.wait()
            if stop.is_set():
                break
            if stop.wait(max(0, next_attempt - time.monotonic())):
                break
            started = time.monotonic()
            refresh_snapshot()
            # Requests arriving during this refresh are covered by its snapshot.
            refresh_requested.clear()
            next_attempt = _next_attempt(started)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        nonlocal running
        running = True
        stop.clear()
        refresh_requested.clear()
        try:
            keep_current_rule_source()
        except OSError as error:  # the source view degrades; the dashboard still serves
            logging.getLogger(__name__).warning("could not keep the analyzer source: %s", error)
        worker = threading.Thread(target=refresh_loop, name="dashboard-index", daemon=True)
        worker.start()
        try:
            yield
        finally:
            stop.set()
            refresh_requested.set()
            # Do not let a stopped lifespan publish another worker on restart.
            from starlette.concurrency import run_in_threadpool

            await run_in_threadpool(worker.join)
            report_display.close()
            running = False

    def snapshot() -> _ReportCache:
        if running and time.monotonic() - checked_at >= BACKGROUND_REFRESH_SECONDS:
            refresh_requested.set()
        if not running:
            # Direct endpoint callers (including legacy integrations) have no lifespan.
            cache.refresh()
        elif not ready:
            raise HTTPException(
                status_code=503, detail="report index is warming up", headers={"Retry-After": "2"}
            )
        return cache

    app = FastAPI(title="Hyena report viewer", lifespan=lifespan)
    app.add_middleware(_StaleIndexHeader, is_stale=lambda: cache.stale)

    # A report is mostly repeated JSON keys and paths: the largest reports are big
    # as sent and compress to a fraction. The dashboard is reached through a relay whose
    # buffered responses have a size ceiling, so without this the biggest reports --
    # the ones with the most observed behaviour -- are exactly the ones that cannot be
    # opened. Browsers ask for gzip; a client that does not still gets the plain body.
    app.add_middleware(GZipMiddleware, minimum_size=GZIP_MINIMUM_BYTES, compresslevel=6)
    sessions = None
    # Administrator login replaces the shared password outright: keeping both would put a
    # browser password prompt in front of the login page, and a per-session login with a
    # lockout is the stronger of the two.
    login_accounts = account_login_enabled()
    credentials = None if login_accounts else configured_credentials()

    if login_accounts:

        def load_report(report_id: str) -> AnalysisReport | None:
            if not running:
                cache.refresh()
            return cache.load(report_id)

        sessions = session_factory(create_engine_from_url())
        install_account_login(
            app, load_report=load_report, sessions=sessions, on_write=lambda: forget_reviews()
        )
    elif credentials is None and not anonymous_access_allowed():
        raise DashboardConfigurationError(
            f"Refusing to start the report viewer without a password. Reports contain attack "
            f"code excerpts, hardcoded addresses, what we see and what we miss, and "
            f"benign-package false positives. Set {DASHBOARD_PASSWORD_FILE_VARIABLE}, or set "
            f"{DASHBOARD_ANONYMOUS_VARIABLE}=1 explicitly if it will only be viewed on this "
            f"machine."
        )

    if credentials is not None:
        user, password = credentials

        @app.middleware("http")
        async def require_password(request: Request, call_next):
            """Every route, including the page and the logo.

            The reports carry evidence excerpts -- attacker code, hardcoded
            addresses, the sandbox's own canary credential string -- so there is
            no part of this worth serving to someone who has not authenticated.
            """

            if not _authorized(request.headers.get("authorization"), user, password):
                return Response(
                    status_code=401,
                    content="authentication required",
                    headers={"WWW-Authenticate": 'Basic realm="Hyena report viewer"'},
                )
            return await call_next(request)

    query_slots = threading.BoundedSemaphore(
        max(1, _environment_number(QUERY_CONCURRENCY_VARIABLE, QUERY_CONCURRENCY_DEFAULT))
    )

    class QueryGate:
        """Held while one query is computed; refuses instead of queueing without limit."""

        def __enter__(self) -> None:
            if not query_slots.acquire(timeout=QUERY_WAIT_SECONDS):
                raise HTTPException(
                    status_code=503,
                    detail="the dashboard is busy computing other queries",
                    headers={"Retry-After": QUERY_RETRY_AFTER},
                )

        def __exit__(self, *exc_info: object) -> None:
            query_slots.release()

    gate = QueryGate()

    review_lock = threading.Lock()
    review_state: dict[str, Any] = {"generation": 0, "expires": 0.0, "rows": {}, "digest": ""}

    def forget_reviews() -> None:
        review_state["generation"] += 1
        review_state["expires"] = 0.0
        published.data = None
        refresh_requested.set()

    def saved_reviews() -> tuple[dict[str, tuple[Any, ...]], str]:
        """Every saved review and a digest of them, read at most every few seconds."""

        if sessions is None:
            return {}, ""
        with review_lock:
            if time.monotonic() < review_state["expires"]:
                return review_state["rows"], review_state["digest"]
            generation = review_state["generation"]
            with sessions() as db:
                rows = {
                    row.report_id: (row.status, row.outcome, row.updated_at.isoformat())
                    for row in db.execute(
                        select(
                            ReportReview.report_id,
                            ReportReview.status,
                            ReportReview.outcome,
                            ReportReview.updated_at,
                        )
                    )
                }
            digest = hashlib.sha256(repr(sorted(rows.items())).encode()).hexdigest()
            if generation == review_state["generation"]:
                review_state.update(
                    rows=rows, digest=digest, expires=time.monotonic() + REVIEW_CACHE_SECONDS
                )
            return rows, digest

    def query_etag(
        current: _ReportCache,
        view: str,
        request: Request,
        page: int,
        limit: int,
        report_id: str | None,
        reviews_digest: str,
        registry: dict[str, Any] | None,
    ) -> str | None:
        """A validator for what this query would return, without computing it.

        Nothing in these responses depends on who is signed in (reviews are shared and
        private notes never enter them), so the user is not part of it. Everything that does
        change the body is: the report snapshot, the normalized query, the saved reviews,
        the registry records behind the overview, and the local day rolling periods use.
        """

        snapshot_tag = current.summary_etag
        if not snapshot_tag:
            return None
        parts = json.dumps(
            [
                view,
                sorted(request.query_params.multi_items()),
                page,
                limit,
                report_id,
                reviews_digest,
                (datetime.now(UTC) + timedelta(hours=9)).date().isoformat(),
                registry,
            ],
            sort_keys=True,
            default=str,
            separators=(",", ":"),
        )
        query_tag = hashlib.sha256(parts.encode()).hexdigest()[:24]
        return f'W/"{snapshot_tag.strip(chr(34))[:16]}-{query_tag}"'

    def dashboard_query(
        view: str, request: Request, page: int, limit: int, report_id: str | None = None
    ) -> Response:
        started = time.monotonic()
        filters = dict(request.query_params)
        if running and published.matches(view, filters, page, limit):
            _, current_reviews_digest = saved_reviews()
            if published.data and published.data.get("review_digest") != current_reviews_digest:
                published.data = None
            prepared = published.view(view)
            if prepared is not None:
                if time.monotonic() - checked_at >= BACKGROUND_REFRESH_SECONDS:
                    refresh_requested.set()
                return Response(
                    json.dumps(prepared, ensure_ascii=False, separators=(",", ":")),
                    media_type="application/json",
                    headers={"Cache-Control": "private, no-cache"},
                )
        current = snapshot()
        review_rows, reviews_digest = saved_reviews()
        registry = get_team_mal_records() if view == "overview" else None
        etag = query_etag(current, view, request, page, limit, report_id, reviews_digest, registry)
        if etag and _matches_etag(request.headers.get("if-none-match"), etag):
            return Response(
                status_code=304, headers={"ETag": etag, "Cache-Control": "private, no-cache"}
            )
        overview_insights = None
        if view == "overview":
            insights = (
                current.index.registration_insights
                if filters.get("insights") == "registrations"
                else current.index.discovery_insights
            )
            overview_insights = insights(filters, review_rows, registry or {}, gate)
            limit = max(3, overview_insights["registrations"]["period_total"] or 0)
        body = current.index.query(view, filters, review_rows, page, limit, report_id, gate)
        if overview_insights is not None:
            body["insights"] = overview_insights
        if view == "context" and body.get("report") is None:
            report = current.load(report_id or "")
            if report is None:
                raise HTTPException(status_code=404, detail="report not found")
            # The direct UUID link may precede background indexing.
            body["report"] = _summary_row(report)
            body.update(items=[], total=0, page=1, limit=limit)
        body["snapshot_age_seconds"] = (
            round(max(0, time.monotonic() - checked_at), 1) if checked_at else 0
        )
        payload = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode()
        logging.getLogger(__name__).info(
            "query_ms=%.1f response_bytes=%d snapshot_age_seconds=%.1f",
            (time.monotonic() - started) * 1000,
            len(payload),
            body["snapshot_age_seconds"],
        )
        headers = {"Cache-Control": "private, no-cache" if etag else "private, no-store"}
        if etag:
            headers["ETag"] = etag
        return Response(payload, media_type="application/json", headers=headers)

    @app.get("/api/dashboard/overview")
    def dashboard_overview(request: Request) -> Response:
        return dashboard_query("overview", request, 1, 4)

    @app.get("/api/dashboard/reports")
    def dashboard_reports(
        request: Request,
        page: Annotated[int, Query(ge=1)] = 1,
        limit: Annotated[int, Query(ge=1, le=100)] = 10,
    ) -> Response:
        return dashboard_query("reports", request, page, limit)

    @app.get("/api/dashboard/packages")
    def dashboard_packages(
        request: Request,
        page: Annotated[int, Query(ge=1)] = 1,
        limit: Annotated[int, Query(ge=1, le=100)] = 10,
    ) -> Response:
        return dashboard_query("packages", request, page, limit)

    @app.get("/api/dashboard/reports/{report_id}/context")
    def dashboard_context(
        report_id: str,
        request: Request,
        page: Annotated[int, Query(ge=1)] = 1,
        limit: Annotated[int, Query(ge=1, le=100)] = 10,
    ) -> Response:
        return dashboard_query("context", request, page, limit, report_id)

    @app.get("/api/reports")
    def list_reports(request: Request, limit: int | None = None, offset: int = 0) -> Response:
        """One page of full reports, newest first.

        Returning the whole directory is what a continuously running pipeline cannot
        afford, so a page is capped rather than merely defaulted: a client asking for
        more than ``MAX_PAGE_SIZE`` gets ``MAX_PAGE_SIZE``, not the directory.
        """

        # A filter this endpoint does not know used to be dropped without a word, and the
        # caller got the newest reports of every kind as if they were the ones it asked for.
        unknown = sorted(set(request.query_params) - REPORT_PAGE_PARAMETERS)
        if unknown:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"unsupported query parameter(s): {', '.join(unknown)}. /api/reports only "
                    "pages full reports (limit, offset); filtered lists are /api/dashboard/reports"
                ),
            )
        current = snapshot()
        page_size = DEFAULT_PAGE_SIZE if limit is None else limit
        if page_size < 1 or offset < 0:
            raise HTTPException(status_code=400, detail="limit must be positive and offset >= 0")
        page_size = min(page_size, MAX_PAGE_SIZE)

        etag = current.listing_etag
        if etag:
            # The page is part of what the caller is holding, so two different pages of
            # the same directory must not share a validator.
            etag = f'"{hashlib.sha256(f"{etag}:{offset}:{page_size}".encode()).hexdigest()[:32]}"'
        if etag and request.headers.get("if-none-match") == etag:
            return Response(status_code=304, headers={"ETag": etag})

        if not page_builds.acquire(timeout=REPORT_PAGE_WAIT_SECONDS):
            raise HTTPException(
                status_code=503,
                detail="another page of full reports is being built",
                headers={"Retry-After": REPORT_PAGE_RETRY_AFTER},
            )
        try:
            body = {
                "items": current.page(offset, page_size),
                "total": current.total,
                "limit": page_size,
                "offset": offset,
            }
            content = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        finally:
            page_builds.release()
        headers = {"Cache-Control": "no-cache"}
        if etag:
            headers["ETag"] = etag
        return Response(content=content, media_type="application/json", headers=headers)

    @app.get("/api/reports/summary")
    def list_report_summaries(request: Request) -> Response:
        current = snapshot()
        encodings = {}
        for part in request.headers.get("accept-encoding", "").lower().split(","):
            name, _, options = part.strip().partition(";")
            try:
                encodings[name] = float(options.partition("=")[2]) if options else 1.0
            except ValueError:
                encodings[name] = 0.0
        compressed = encodings.get("gzip", encodings.get("*", 0)) > 0
        etag = current.summary_etag
        if etag and compressed:
            etag = etag[:-1] + '-gzip"'
        if etag and request.headers.get("if-none-match") == etag:
            return Response(status_code=304, headers={"ETag": etag, "Vary": "Accept-Encoding"})
        headers = {
            "Cache-Control": "no-cache",
            "Vary": "Accept-Encoding",
            "Content-Encoding": "gzip" if compressed else "identity",
        }
        if etag:
            headers["ETag"] = etag
        return Response(
            content=current.summary_gzip if compressed else current.summary_payload,
            media_type="application/json",
            headers=headers,
        )

    @app.get("/api/reports/{report_id}/sast-rules/{signal_id}")
    def get_rule_source(report_id: str, signal_id: str) -> dict[str, Any]:
        report = display_object(report_id, "context")
        signal = json.loads(display_bytes(report_id, "signal", signal_id))
        if signal.get("display_source") != "sast":
            raise HTTPException(status_code=404, detail="SAST signal not found")
        report["sast_signals"] = {**report["sast_signals"], "signals": [signal]}
        try:
            return report_rule_source(report, signal_id)
        except KeyError:
            raise HTTPException(status_code=404, detail="SAST signal not found") from None

    def display_bytes(report_id: str, part: str, signal_id: str | None = None) -> bytes:
        current = snapshot()
        path = current.download_path(report_id)
        if path is None:
            raise HTTPException(status_code=404, detail="report not found")
        entry = current._entries[path.name]
        try:
            if part == "priority":
                return priority_view.read(path, entry[:2])
            if not running:
                report_display.prepare(path, entry[:2], entry[3].get("evidence_basis"))
            return report_display.read(
                path, entry[:2], part, entry[3].get("evidence_basis"), signal_id=signal_id
            )
        except DisplayPending as exc:
            raise HTTPException(
                status_code=503,
                detail="report display is being prepared",
                headers={"Retry-After": "1", "X-Hyena-Preparing": "1"},
            ) from exc
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="report display item not found") from exc
        except ValueError as exc:
            raise HTTPException(
                status_code=413, detail="Download the raw JSON to check it."
            ) from exc
        except OSError as exc:
            raise HTTPException(
                status_code=503,
                detail="report display is unavailable",
                headers={"Retry-After": "2"},
            ) from exc

    def display_object(report_id: str, part: str) -> dict[str, Any]:
        return json.loads(display_bytes(report_id, part))

    @app.get("/api/reports/{report_id}/view/{part}")
    def report_part(report_id: str, part: str) -> Response:
        if part not in {"sast", "dast", "decision", "metadata", "priority"}:
            raise HTTPException(status_code=404, detail="unknown report view")
        return Response(
            display_bytes(report_id, part),
            media_type="application/json",
            headers={"Cache-Control": "private, no-cache"},
        )

    @app.get("/api/reports/{report_id}/signals/{signal_id}")
    def report_signal(report_id: str, signal_id: str) -> Response:
        return Response(
            display_bytes(report_id, "signal", signal_id),
            media_type="application/json",
            headers={"Cache-Control": "private, no-cache"},
        )

    @app.get("/api/reports/{report_id}/dast-context")
    def get_dast_context(report_id: str) -> dict[str, Any]:
        report = display_object(report_id, "context")
        root = Path(
            os.environ.get("HYENA_DASHBOARD_DAST_ROOT", str(_reports_root().parent / "dast-work"))
        )
        return report_dast_context(report, root)

    @app.get("/api/reports/{report_id}/package-context")
    def get_package_context(report_id: str) -> dict[str, Any]:
        report = display_object(report_id, "context")
        saved_context = report["artifact"].get("metadata", {}).get("package_context")
        if isinstance(saved_context, dict):
            return saved_context
        package = report["artifact"]["package"]
        return package_context(package["ecosystem"], package["name"], package.get("version"))

    @app.get("/api/reports/{report_id}")
    def get_report(report_id: str) -> dict[str, Any]:
        current = snapshot()
        report = current.report(report_id)
        if report is None:
            raise HTTPException(status_code=404, detail="report not found")
        return report

    @app.get("/api/reports/{report_id}/download")
    def download_report(report_id: str) -> FileResponse:
        path = snapshot().download_path(report_id)
        if path is None:
            raise HTTPException(status_code=404, detail="report not found")
        compressed = path.name.endswith(".gz")
        return FileResponse(
            path,
            media_type="application/gzip" if compressed else "application/json",
            filename=f"hyena-report-{report_id}.json" + (".gz" if compressed else ""),
            headers={
                "Cache-Control": "private, no-store",
                "X-Content-Type-Options": "nosniff",
                **({"Content-Encoding": "identity"} if compressed else {}),
            },
        )

    @app.get("/api/reports/{report_id}/overview")
    def report_overview(report_id: str) -> dict[str, Any]:
        return display_object(report_id, "overview")

    # These are `async def` on purpose: a sync handler takes one of the 40 worker threads, and
    # while queries had them all the page, the icon and the assets could not be served. They
    # read a small, cached file and never wait on anything.
    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request) -> Response:
        if running and time.monotonic() - checked_at >= BACKGROUND_REFRESH_SECONDS:
            refresh_requested.set()
        encoded = published.encoded_document()
        if (
            request is not None
            and encoded is not None
            and "gzip" in request.headers.get("accept-encoding", "")
        ):
            body, digest = encoded
            headers = {
                "Cache-Control": "private, no-cache",
                "Content-Encoding": "gzip",
                "Vary": "Accept-Encoding",
                "ETag": f'W/"{digest}"',
            }
            if _matches_etag(request.headers.get("if-none-match"), headers["ETag"]):
                return Response(status_code=304, headers=headers)
            return Response(body, media_type="text/html; charset=utf-8", headers=headers)
        return Response(
            published.document(),
            media_type="text/html; charset=utf-8",
            headers={"Cache-Control": "private, no-cache"},
        )

    @app.get("/legacy", response_class=HTMLResponse)
    async def legacy() -> Response:
        return Response(_static_bytes(DASHBOARD_LEGACY_HTML), media_type="text/html; charset=utf-8")

    # Behind the same password middleware as every route: a mounted app is still
    # inside it. The scripts are not secret, but nothing is served unauthenticated.
    app.mount("/assets", _RevalidatedStaticFiles(directory=DASHBOARD_ASSETS), name="assets")

    @app.get("/logo.png")
    async def logo() -> Response:
        return Response(_static_bytes(DASHBOARD_LOGO), media_type="image/png")

    @app.get("/favicon.ico")
    async def favicon() -> Response:
        if not DASHBOARD_FAVICON.is_file():
            return Response(status_code=204)
        return Response(
            _static_bytes(DASHBOARD_FAVICON),
            media_type="image/svg+xml",
            headers={"Cache-Control": "public, max-age=86400"},
        )

    app.add_middleware(RequestTiming)
    return app

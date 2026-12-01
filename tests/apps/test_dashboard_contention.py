"""One slow dashboard query must not stop the viewer from answering

Queries computed under a lock that every other query also needed ran one at a time, every
waiter held a worker thread, and once those were gone even the page could not be served.
"""

from __future__ import annotations

import json
import logging
import math
import os
import threading
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import pytest
from fastapi import HTTPException
from hyena_dashboard_api import app as dashboard
from hyena_dashboard_api import queries
from hyena_dashboard_api.queries import QueryIndex
from starlette.requests import Request

from tests.apps.test_dashboard_api import _endpoint, _get, _get_with_headers, _write_report
from tests.apps.test_dashboard_queries import rows


def request(query: dict[str, str] | None = None, headers: dict[str, str] | None = None) -> Request:
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/api/dashboard/reports",
            "query_string": urlencode(query or {}).encode(),
            "headers": [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()],
        }
    )


@pytest.fixture(autouse=True)
def local_viewer(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(dashboard.DASHBOARD_ANONYMOUS_VARIABLE, "1")


@pytest.fixture
def reports_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "reports"
    directory.mkdir()
    monkeypatch.setenv("HYENA_REPORTS_DIR", str(directory))
    _write_report(directory, "one.json")
    return directory


# --- QueryIndex: no lock during computation, one computation per key --------------------


def test_callers_of_the_same_query_share_one_computation(monkeypatch: pytest.MonkeyPatch) -> None:
    index = QueryIndex(rows())
    calls: list[int] = []
    started, release = threading.Event(), threading.Event()

    def slow(*args: object, **kwargs: object) -> dict[str, object]:
        calls.append(1)
        started.set()
        assert release.wait(5)
        return {"total": 7}

    monkeypatch.setattr(index, "_query", slow)
    results: list[dict[str, object]] = []
    threads = [
        threading.Thread(
            target=lambda: results.append(index.query("reports", {}, {}, 1, 10)), daemon=True
        )
        for _ in range(3)
    ]
    threads[0].start()
    assert started.wait(5)
    for thread in threads[1:]:
        thread.start()
    release.set()
    for thread in threads:
        thread.join(5)

    assert len(calls) == 1
    assert results == [{"total": 7}] * 3
    results[0]["total"] = 0  # A caller's edit is not the cached answer.
    assert index.query("reports", {}, {}, 1, 10) == {"total": 7}
    assert len(calls) == 1


def test_different_queries_compute_at_the_same_time(monkeypatch: pytest.MonkeyPatch) -> None:
    index = QueryIndex(rows())
    both_running = threading.Barrier(2, timeout=5)

    def meet(*args: object, **kwargs: object) -> dict[str, object]:
        both_running.wait()  # Broken if the second query cannot start until the first ends.
        return {}

    monkeypatch.setattr(index, "_query", meet)
    failures: list[BaseException] = []

    def run(view: str) -> None:
        try:
            index.query(view, {}, {}, 1, 10)
        except BaseException as exc:
            failures.append(exc)

    threads = [threading.Thread(target=run, args=(view,)) for view in ("reports", "packages")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)

    assert failures == []


def test_a_failed_computation_reaches_every_waiter_and_is_not_cached(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    index = QueryIndex(rows())
    started, release = threading.Event(), threading.Event()
    attempts: list[int] = []

    def flaky(*args: object, **kwargs: object) -> dict[str, object]:
        attempts.append(1)
        if len(attempts) == 1:
            started.set()
            assert release.wait(5)
            raise RuntimeError("boom")
        return {"total": 1}

    monkeypatch.setattr(index, "_query", flaky)
    errors: list[BaseException] = []

    def call() -> None:
        try:
            index.query("reports", {}, {}, 1, 10)
        except RuntimeError as exc:
            errors.append(exc)

    threads = [threading.Thread(target=call) for _ in range(2)]
    threads[0].start()
    assert started.wait(5)
    threads[1].start()
    release.set()
    for thread in threads:
        thread.join(5)

    assert len(errors) == 2 and len(attempts) == 1
    assert index.query("reports", {}, {}, 1, 10) == {"total": 1}


def test_the_response_cache_stays_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    index = QueryIndex(rows())
    monkeypatch.setattr(index, "_query", lambda *a, **k: {"page": a[3]})
    for page in range(1, 100):
        index.query("reports", {}, {}, page, 10)

    assert len(index._responses) == queries.RESPONSE_CACHE_ENTRIES == 64
    assert index._inflight == {}


# --- /context: same answer, without scanning every row per report -----------------------


def _reference_context(index: QueryIndex, scope, reviews, page, limit, report_id):
    """The previous implementation: every row, every time."""

    every = index.reviewed(reviews)
    scoped = index.select(every, scope)
    result = {
        "scope": queries.summarize(scoped),
        "total_reports": len(every),
        "missing_collected": sum(r["_collected"] is None for r in every),
    }
    report = next((r for r in every if r["report_id"] == report_id), None)
    if report is None:
        return {**result, "report": None}
    peers = [r for r in every if queries.package_key(r) == queries.package_key(report)]
    latest = next((r for r in peers if r["report_id"] == report.get("latest_report_id")), None)
    result.update(
        report=index.public(report),
        latest=index.public(latest) if latest else None,
        other_malicious=[
            index.public(r)
            for r in peers
            if r["report_id"] in index.latest_ids
            and r.get("version") != report.get("version")
            and r.get("final_label") == "malicious"
        ][:10],
    )
    selected = queries.ordered(peers)
    total = len(selected)
    page = min(page, max(1, math.ceil(total / limit)))
    return {
        **result,
        "items": [index.public(r) for r in selected[(page - 1) * limit : page * limit]],
        "total": total,
        "page": page,
        "limit": limit,
    }


def test_context_matches_the_full_scan_answer_including_saved_reviews() -> None:
    index = QueryIndex(rows())
    reviews = {
        "report-000": ("completed", "confirmed_malicious", "2026-09-30T00:00:00+00:00"),
        "report-004": ("completed", "false_positive", "2026-09-30T00:00:00+00:00"),
        "report-008": ("pending", None),
    }
    for scope in ({"period": "all"}, {"period": "7", "eco": "npm"}, {}):
        for report_id in ("report-000", "report-004", "report-013", "report-047", "missing"):
            for page, limit in ((1, 10), (2, 3), (9, 2)):
                got = index.query("context", dict(scope), reviews, page, limit, report_id)
                assert got == _reference_context(index, scope, reviews, page, limit, report_id), (
                    scope,
                    report_id,
                    page,
                    limit,
                )


def test_context_scans_all_rows_once_per_scope_not_once_per_report(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    index = QueryIndex(rows())
    scans: list[int] = []
    select = index.select
    monkeypatch.setattr(index, "select", lambda *a, **k: scans.append(1) or select(*a, **k))

    for report_id in ("report-001", "report-002", "report-003"):
        index.query("context", {"period": "all"}, {}, 1, 10, report_id)

    assert len(scans) == 1


# --- app: gate, page availability, validators -------------------------------------------


def test_page_and_icon_answer_while_every_query_slot_is_busy(
    reports_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(dashboard.QUERY_CONCURRENCY_VARIABLE, "1")
    monkeypatch.setattr(dashboard, "QUERY_WAIT_SECONDS", 0.05)
    started, release = threading.Event(), threading.Event()
    real = QueryIndex._query

    def slow(self: QueryIndex, view: str, *args: Any) -> dict[str, object]:
        if view == "packages":
            started.set()
            assert release.wait(5)
        return real(self, view, *args)

    monkeypatch.setattr(QueryIndex, "_query", slow)
    app = dashboard.create_app()
    packages = _endpoint(app, "/api/dashboard/packages")
    reports = _endpoint(app, "/api/dashboard/reports")
    warm = reports(request({"period": "all"}), page=1, limit=10)  # Cached before the stall.
    blocker = threading.Thread(
        target=lambda: packages(request({"period": "all"}), page=1, limit=10), daemon=True
    )
    blocker.start()
    assert started.wait(5)
    try:
        with pytest.raises(HTTPException) as busy:
            reports(request({"period": "30"}), page=1, limit=10)
        assert busy.value.status_code == 503
        assert busy.value.headers == {"Retry-After": dashboard.QUERY_RETRY_AFTER}
        # A cached answer does not need a slot; the page, logo and icon never did.
        assert reports(request({"period": "all"}), page=1, limit=10).body == warm.body
        assert _get(app, "/")[0] == 200
        assert _get(app, "/logo.png")[0] == 200
        assert _get(app, "/favicon.ico")[0] == 200
    finally:
        release.set()
        blocker.join(5)
    # The slot is free again afterwards.
    assert reports(request({"period": "30"}), page=1, limit=10).status_code == 200


def test_favicon_is_the_brand_mark() -> None:
    status, headers, body = _get_with_headers(dashboard.create_app(), "/favicon.ico")

    assert status == 200 and headers["content-type"].startswith("image/svg+xml")
    assert body == dashboard.DASHBOARD_FAVICON.read_bytes()


def test_an_unchanged_query_is_answered_with_304_without_computing(
    reports_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = dashboard.create_app()
    reports = _endpoint(app, "/api/dashboard/reports")
    first = reports(request({"period": "all", "q": "x"}), page=1, limit=10)
    etag = first.headers["etag"]
    assert etag.startswith('W/"') and first.headers["cache-control"] == "private, no-cache"

    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("computed a query the browser already holds")

    with monkeypatch.context() as patched:
        patched.setattr(QueryIndex, "query", forbidden)
        same = reports(
            request({"q": "x", "period": "all"}, {"If-None-Match": f'"other", {etag}'}),
            page=1,
            limit=10,
        )
    assert same.status_code == 304 and not same.body and same.headers["etag"] == etag
    assert same.headers["cache-control"] == "private, no-cache"

    # Another query, another page or another report set is not the same answer.
    other = reports(request({"period": "all", "q": "y"}), page=1, limit=10).headers["etag"]
    paged = reports(request({"period": "all", "q": "x"}), page=2, limit=10).headers["etag"]
    assert len({etag, other, paged}) == 3
    _write_report(reports_dir, "two.json")
    os.utime(reports_dir / "two.json", ns=(2_000_000_000_000_000_000, 2_000_000_000_000_000_000))
    changed = _endpoint(dashboard.create_app(), "/api/dashboard/reports")(
        request({"period": "all", "q": "x"}), page=1, limit=10
    )
    assert changed.headers["etag"] != etag


# --- refresh log line -------------------------------------------------------------------


def test_index_refresh_line_keeps_its_keys_and_adds_phase_timings(
    reports_dir: Path, caplog: pytest.LogCaptureFixture
) -> None:
    cache = dashboard._ReportCache()
    with caplog.at_level(logging.INFO, logger="hyena_dashboard_api.app"):
        cache.refresh(force=True)

    line = next(r.getMessage() for r in caplog.records if "index_refresh_ms=" in r.getMessage())
    assert line.startswith("index_refresh_ms=")
    assert " parsed_reports=1 " in line
    keys = [part.split("=")[0] for part in line.split()]
    assert keys[:2] == ["index_refresh_ms", "parsed_reports"]
    assert {"glob_ms", "stat_ms", "parse_ms", "index_ms", "encode_ms", "etag_ms"} <= set(keys)


def test_directory_fingerprint_skips_hidden_and_shadowed_files(tmp_path: Path) -> None:
    (tmp_path / "a.json").write_text("{}")
    (tmp_path / "a.json.gz").write_bytes(b"x")
    (tmp_path / "b.json.gz").write_bytes(b"x")
    (tmp_path / ".c.json").write_text("{}")
    (tmp_path / "d.txt").write_text("")

    assert [name for name, _, _ in dashboard._directory_fingerprint(tmp_path)] == [
        "a.json",
        "b.json.gz",
    ]


# --- parsed-report cache ----------------------------------------------------------------


@pytest.fixture
def parses(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    seen: list[str] = []
    real = dashboard._load_report
    monkeypatch.setattr(
        dashboard, "_load_report", lambda path: seen.append(path.name) or real(path)
    )
    return seen


def test_a_report_is_parsed_once_until_its_file_changes(tmp_path: Path, parses: list[str]) -> None:
    _write_report(tmp_path, "one.json")
    cache = dashboard._ParsedReports()

    first = cache.entry(tmp_path / "one.json")
    assert cache.entry(tmp_path / "one.json") is first
    assert parses == ["one.json"]

    stat = (tmp_path / "one.json").stat()
    os.utime(tmp_path / "one.json", ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000_000))
    assert cache.entry(tmp_path / "one.json") is not first
    assert parses == ["one.json", "one.json"]
    assert len(cache._entries) == 1  # The old revision does not stay beside the new one.


def test_the_parsed_report_cache_is_bounded_by_count_and_bytes(
    tmp_path: Path, parses: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("a.json", "b.json", "c.json"):
        _write_report(tmp_path, name)
    monkeypatch.setenv(dashboard.DETAIL_CACHE_ENTRIES_VARIABLE, "2")
    cache = dashboard._ParsedReports()
    for name in ("a.json", "b.json", "c.json"):
        cache.entry(tmp_path / name)
    assert len(cache._entries) == 2
    cache.entry(tmp_path / "a.json")  # Evicted first, so parsed again.
    assert parses == ["a.json", "b.json", "c.json", "a.json"]

    # A byte budget smaller than one report keeps nothing.
    monkeypatch.setenv(dashboard.DETAIL_CACHE_ENTRIES_VARIABLE, "16")
    monkeypatch.setenv(dashboard.DETAIL_CACHE_MB_VARIABLE, "0")
    empty = dashboard._ParsedReports()
    empty.entry(tmp_path / "a.json")
    assert len(empty._entries) == 0


def test_detail_endpoints_reuse_one_parse(reports_dir: Path, parses: list[str]) -> None:
    app = dashboard.create_app()
    dashboard._PARSED_REPORTS.clear()
    listing = json.loads(_endpoint(app, "/api/reports")(request()).body)
    report_id = listing["items"][0]["report_id"]
    parses.clear()

    first = _endpoint(app, "/api/reports/{report_id}")(report_id)
    second = _endpoint(app, "/api/reports/{report_id}")(report_id)
    _endpoint(app, "/api/reports/{report_id}/package-context")(report_id)

    assert first is second
    assert parses == ["one.json"]

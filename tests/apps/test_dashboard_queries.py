"""Server queries must retain the browser model's counting and selection semantics."""

from __future__ import annotations

import asyncio
import gzip
import json
import shutil
import subprocess
import threading
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode

import pytest
from hyena_dashboard_api import app as dashboard
from hyena_dashboard_api.queries import QueryIndex
from starlette.requests import Request

from tests.apps.test_dashboard_api import _endpoint, _write_report


def rows():
    result = []
    for i in range(48):
        result.append(
            dict(
                report_id=f"report-{i:03}",
                name=f"demo-{i % 4}",
                ecosystem="npm" if i % 2 else "pypi",
                version=str(i % 3),
                sha256="a" * 64,
                filename="demo.tgz",
                dast_profile="dast 1",
                created_at=f"2026-09-{1 + i // 3:02}T15:00:00+00:00",
                collected_at="2026-09-01T14:59:59+00:00" if i % 5 else None,
                final_label=[
                    "malicious",
                    "benign",
                    "suspicious",
                    "insufficient_evidence",
                    None,
                    "inconclusive",
                ][i % 6],
                raw_label="suspicious",
                risk_score=None if i % 4 else 0.89996,
                review_status=["pending", "completed", "in_progress", "not_required"][i % 4],
                review_outcome="false_positive" if i % 2 else "confirmed_malicious",
                evidence_basis="weak_signals",
                review_priority="high" if i % 3 else "low",
                sast_outcome="succeeded",
                dast_outcome="skipped" if i % 3 else "succeeded",
                limitations=[],
                error_stages=[],
            )
        )
    # Ties, unknown identities and missing timestamps must not invent a unique latest.
    result[-1]["created_at"] = result[-13]["created_at"]
    result[-2]["sha256"] = None
    result[-3]["created_at"] = None
    return result


def test_overview_recent_packages_skip_repeated_runs_before_limiting():
    fixture = rows()[:7]
    for i, row in enumerate(fixture):
        row.update(
            name="repeated" if i < 4 else "other",
            ecosystem="npm" if i < 5 else "pypi",
            created_at=f"2026-09-{29 - i:02}T00:00:00Z",
        )
    result = QueryIndex(fixture).query("overview", {"period": "all"}, {}, 1, 4)
    assert [r["report_id"] for r in result["items"]] == [
        "report-000",
        "report-004",
        "report-005",
    ]
    assert result["stats"]["reports"] == 7
    npm = QueryIndex(fixture).query("overview", {"period": "all", "eco": "npm"}, {}, 1, 4)
    assert len(npm["items"]) == 2
    assert QueryIndex([]).query("overview", {"period": "all"}, {}, 1, 4)["items"] == []


def test_overview_trend_keeps_recent_30_days_with_long_history():
    now = datetime.now(UTC)
    fixture = rows()[:4]
    fixture[0]["created_at"] = fixture[1]["created_at"] = now.isoformat()
    fixture[2]["created_at"] = "2020-01-01T00:00:00Z"
    fixture[3]["created_at"] = None
    result = QueryIndex(fixture).query("overview", {"period": "all"}, {}, 1, 4)
    trend = result["trend"]
    today = (now + timedelta(hours=9)).date()
    assert len(trend) == 30
    assert trend[0]["date"] == (today - timedelta(days=29)).isoformat()
    assert trend[-1]["date"] == today.isoformat()
    assert trend[-1]["npm"] == trend[-1]["pypi"] == 1
    assert sum(p["total"] for p in trend) == 2
    assert result["stats"]["reports"] == 4


def test_overview_trend_splits_actionable_verdicts_by_ecosystem():
    fixture = rows()[:8]
    for row, (eco, verdict, review) in zip(
        fixture,
        [
            ("npm", "malicious", None),
            ("npm", "suspicious", None),
            ("pypi", "suspicious", None),
            ("pypi", "malicious", "false_positive"),
            ("pypi", "suspicious", "confirmed_malicious"),
            ("npm", "benign", None),
            ("npm", "inconclusive", None),
            ("pypi", "insufficient_evidence", None),
        ],
        strict=True,
    ):
        row.update(
            ecosystem=eco,
            final_label=verdict,
            review_status="completed" if review else "pending",
            review_outcome=review,
            created_at=datetime.now(UTC).isoformat(),
        )
    response = QueryIndex(fixture).query("overview", {"period": "all"}, {}, 1, 4)
    point = response["trend"][-1]
    assert point["ecosystems"] == {
        "npm": {"malicious": 1, "suspicious": 1},
        "pypi": {"malicious": 1, "suspicious": 1},
    }
    assert point["total"] == 8
    assert all(
        not any(v for eco in p["ecosystems"].values() for v in eco.values())
        for p in response["trend"][:-1]
    )


def test_review_queue_uses_automatic_verdict_even_after_false_positive_review():
    fixture = rows()[:4]
    for row, verdict in zip(
        fixture, ["malicious", "malicious", "suspicious", "inconclusive"], strict=True
    ):
        row.update(final_label=verdict, review_status="pending", review_outcome=None)
    fixture[1].update(review_status="completed", review_outcome="false_positive")
    index = QueryIndex(fixture)
    base = {"period": "all", "analysis_verdict": "malicious"}
    pending = index.query("reports", {**base, "review": "pending"}, {}, 1, 10)
    assert [r["report_id"] for r in pending["items"]] == ["report-000"]
    completed = index.query("reports", {**base, "review": "completed"}, {}, 1, 10)
    assert [r["report_id"] for r in completed["items"]] == ["report-001"]
    assert completed["items"][0]["review_outcome"] == "false_positive"
    suspicious = index.query(
        "reports", {"period": "all", "analysis_verdict": "suspicious"}, {}, 1, 10
    )
    assert [r["report_id"] for r in suspicious["items"]] == ["report-002"]
    public = index.query("reports", {"period": "all", "verdict": "malicious"}, {}, 1, 10)
    assert [r["report_id"] for r in public["items"]] == ["report-000"]


def test_queries_match_existing_javascript_model():
    node = shutil.which("node")
    if node is None:
        pytest.skip("JavaScript model comparison requires Node.js")
    fixture = rows()
    filters = [{"period": "all"}, {"period": "custom", "from": "2026-09-02", "to": "2026-09-07"}]
    for key, values in {
        "group": ["versions"],
        "eco": ["npm", "pypi"],
        "review": ["required", "completed"],
        "verdict": ["malicious", "false_positive", "unknown"],
        "risk_min": ["90"],
        "q": ["DEMO-1", "report-003"],
        "basis": ["weak_signals"],
        "concern": ["uncertain"],
        "missing_risk": ["yes"],
        "limited": ["yes"],
        "changed": ["yes"],
        "dast": ["skipped", "unknown"],
        "sort": ["priority", "oldest", "risk_asc", "risk_desc"],
        "date_basis": ["collected"],
    }.items():
        filters.extend({"period": "all", key: value} for value in values)
    filters += [
        {"period": "custom", "from": "2026-09-01", "to": "2026-09-01", "date_basis": "collected"},
        {"period": "all", "group": "versions", "verdict": "malicious"},
    ]
    program = """
      globalThis.$t=text=>text;
      globalThis.$tf=(text,...fields)=>text.replace(/\{(\d+)\}/g,(m,i)=>fields[i]);
      const fs=require('fs'),path=require('path');
      const input=JSON.parse(fs.readFileSync(0,'utf8'));
      const M=require(path.resolve('apps/dashboard/assets/model.js'));
      const A=require(path.resolve('apps/dashboard/assets/api.js'));
      const rows=input.rows.map(A.fromSummary);
      console.log(JSON.stringify(input.filters.map(f=>{
        const selected=M.select(rows,f);
        return {ids:selected.map(r=>r.id),
                stats:M.summarize(selected),trend:M.trend(selected,f)};
      })));
    """
    expected = json.loads(
        subprocess.check_output(
            [node, "-e", program],
            input=json.dumps({"rows": fixture, "filters": filters}).encode(),
        )
    )
    index = QueryIndex(fixture)
    for f, oracle in zip(filters, expected, strict=True):
        actual = index.query("reports", f, {}, 1, 100)
        assert [r["report_id"] for r in actual["items"]] == oracle["ids"], f
        assert actual["stats"] == oracle["stats"], f
        assert index.trend(index.select(index.rows, f), f) == oracle["trend"], f


def test_packages_and_context_are_bounded_and_keep_full_history():
    index = QueryIndex(rows())
    f = {"period": "all", "q": "report-000"}
    response = index.query("packages", f, {}, 1, 10)
    group = response["groups"][0]
    assert response["total"] == 1
    assert group["matching_count"] == 1 and group["history_count"] == 12
    assert group["versions"] == 3
    response = index.query("context", {"period": "all"}, {}, 1, 2, "report-000")
    assert response["total"] == 12 and len(response["items"]) == 2
    assert response["report"]["run"] == 1
    assert response["report"]["recency"] == "historical"
    assert response["latest"]["report_id"] == "report-036"


def test_review_overlay_changes_filters_counts_and_facets_together():
    index = QueryIndex(rows())
    f = {"period": "all", "review": "required"}
    before = index.query("reports", f, {}, 1, 100)
    after = index.query("reports", f, {"report-000": ("completed", "false_positive")}, 1, 100)
    assert after["total"] == before["total"] - 1
    assert after["scope"]["counted"]["malicious"] == before["scope"]["counted"]["malicious"] - 1
    assert after["facets"]["reviews"]["completed"] == before["facets"]["reviews"]["completed"] + 1
    assert index.rows[0]["review_status"] == "pending"


def request(query=None, headers=None):
    return Request(
        dict(
            type="http",
            method="GET",
            path="/api/dashboard/reports",
            query_string=urlencode(query or {}).encode(),
            headers=[(k.encode(), v.encode()) for k, v in (headers or {}).items()],
        )
    )


def test_summary_reuses_compression_and_negotiates_encoding(tmp_path, monkeypatch):
    monkeypatch.setenv("HYENA_REPORTS_DIR", str(tmp_path))
    monkeypatch.setenv("HYENA_DASHBOARD_ALLOW_ANONYMOUS", "1")
    _write_report(tmp_path, "one.json")
    app = dashboard.create_app()
    endpoint = _endpoint(app, "/api/reports/summary")
    first = endpoint(request(headers={"accept-encoding": "gzip"}))
    assert first.headers["content-encoding"] == "gzip"
    assert json.loads(gzip.decompress(first.body))[0]["report_id"]

    def forbidden(*args, **kwargs):
        raise AssertionError("unchanged summary was compressed again")

    monkeypatch.setattr(dashboard.gzip, "compress", forbidden)
    assert endpoint(request(headers={"accept-encoding": "gzip"})).body is first.body
    identity = endpoint(request(headers={"accept-encoding": "gzip;q=0, *;q=1"}))
    assert identity.headers["content-encoding"] == "identity"
    assert identity.headers["etag"] != first.headers["etag"]
    unchanged = endpoint(
        request(headers={"accept-encoding": "gzip", "if-none-match": first.headers["etag"]})
    )
    assert unchanged.status_code == 304 and not unchanged.body
    assert unchanged.headers["vary"] == "Accept-Encoding"


def test_lifespan_serves_last_snapshot_without_scanning_requests(tmp_path, monkeypatch):
    monkeypatch.setenv("HYENA_REPORTS_DIR", str(tmp_path))
    monkeypatch.setenv("HYENA_DASHBOARD_ALLOW_ANONYMOUS", "1")
    _write_report(tmp_path, "one.json")
    scanned = threading.Event()
    scan = dashboard._directory_fingerprint

    def fingerprint(root):
        scanned.set()
        return scan(root)

    monkeypatch.setattr(dashboard, "_directory_fingerprint", fingerprint)
    app = dashboard.create_app()
    endpoint = _endpoint(app, "/api/dashboard/overview")

    async def exercise():
        async with app.router.lifespan_context(app):
            for _ in range(200):
                try:
                    response = endpoint(request({"period": "all"}))
                    break
                except dashboard.HTTPException as exc:
                    assert exc.status_code == 503
                    await asyncio.sleep(0.01)
            else:
                pytest.fail("index never became ready")
            assert scanned.is_set()
            assert json.loads(response.body)["stats"]["reports"] == 1
            scanned.clear()
            for _ in range(5):
                assert endpoint(request({"period": "all"})).status_code == 200
            assert not scanned.is_set()

    asyncio.run(exercise())


def test_background_refresh_recovers_without_publishing_partial_or_empty_state(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("HYENA_REPORTS_DIR", str(tmp_path))
    monkeypatch.setenv("HYENA_DASHBOARD_ALLOW_ANONYMOUS", "1")
    monkeypatch.setattr(dashboard, "BACKGROUND_REFRESH_SECONDS", 0.02)
    monkeypatch.setenv(dashboard.REFRESH_MIN_SECONDS_VARIABLE, "0")
    _write_report(tmp_path, "one.json")
    original = (tmp_path / "one.json").read_bytes()
    app = dashboard.create_app()
    endpoint = _endpoint(app, "/api/dashboard/overview")

    async def wait_count(count):
        for _ in range(200):
            try:
                result = json.loads(endpoint(request({"period": "all"})).body)
                if result["stats"]["reports"] == count:
                    return result
            except dashboard.HTTPException:
                pass
            await asyncio.sleep(0.01)
        pytest.fail(f"expected {count} reports after refresh")

    async def exercise():
        async with app.router.lifespan_context(app):
            await wait_count(1)
            (tmp_path / "one.json").write_bytes(b'{"incomplete":')
            await asyncio.sleep(0.05)
            assert json.loads(endpoint(request({"period": "all"})).body)["stats"]["reports"] == 1
            (tmp_path / "one.json").write_bytes(original)
            _write_report(tmp_path, "two.json")
            await wait_count(2)

    asyncio.run(exercise())


def test_query_cache_is_bounded_and_concurrent_readers_share_one_calculation(monkeypatch):
    from concurrent.futures import ThreadPoolExecutor

    index = QueryIndex(rows())
    original = index._query
    calls = 0

    def count(*args, **kwargs):
        nonlocal calls
        calls += 1
        return original(*args, **kwargs)

    monkeypatch.setattr(index, "_query", count)
    with ThreadPoolExecutor(max_workers=5) as pool:
        results = list(
            pool.map(lambda _: index.query("overview", {"period": "all"}, {}, 1, 4), range(5))
        )
    assert calls == 1
    assert all(r["stats"] == results[0]["stats"] for r in results)
    results[0]["snapshot_age_seconds"] = 123
    assert "snapshot_age_seconds" not in index.query("overview", {"period": "all"}, {}, 1, 4)
    for i in range(70):
        index.query("reports", {"period": "all", "q": str(i)}, {}, 1, 10)
    assert len(index._responses) == 64


def test_refresh_and_dashboard_queries_do_not_build_legacy_json_or_gzip(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor

    monkeypatch.setenv("HYENA_REPORTS_DIR", str(tmp_path))
    monkeypatch.setenv("HYENA_DASHBOARD_ALLOW_ANONYMOUS", "1")
    _write_report(tmp_path, "one.json")
    dumps, compress = dashboard.json.dumps, dashboard.gzip.compress
    serializations, compressions = [], []

    def counted_dumps(value, *args, **kwargs):
        if isinstance(value, list):
            serializations.append(1)
        return dumps(value, *args, **kwargs)

    def counted_gzip(*args, **kwargs):
        compressions.append(1)
        return compress(*args, **kwargs)

    monkeypatch.setattr(dashboard.json, "dumps", counted_dumps)
    monkeypatch.setattr(dashboard.gzip, "compress", counted_gzip)
    cache = dashboard._ReportCache()
    cache.refresh()
    cache.index.query("overview", {"period": "all"}, {}, 1, 4)
    _write_report(tmp_path, "two.json")
    cache.refresh()
    cache.index.query("reports", {"period": "all"}, {}, 1, 10)
    assert serializations == compressions == []
    # Five legacy callers share a single generation, while normal readers build none.
    with ThreadPoolExecutor(max_workers=5) as pool:
        bodies = list(pool.map(lambda _: cache.summary_gzip, range(5)))
    assert len(serializations) == len(compressions) == 1
    assert all(body is bodies[0] for body in bodies)
    assert len(json.loads(gzip.decompress(bodies[0]))) == 2
    assert json.loads(cache.summary_payload) == json.loads(gzip.decompress(bodies[0]))
    assert len(serializations) == len(compressions) == 1


def test_summary_conditional_request_does_not_generate_a_body(tmp_path, monkeypatch):
    monkeypatch.setenv("HYENA_REPORTS_DIR", str(tmp_path))
    monkeypatch.setenv("HYENA_DASHBOARD_ALLOW_ANONYMOUS", "1")
    _write_report(tmp_path, "one.json")
    cache = dashboard._ReportCache()
    cache.refresh()
    tag = cache.summary_etag[:-1] + '-gzip"'

    def forbidden(*args, **kwargs):
        raise AssertionError("conditional request generated a legacy representation")

    monkeypatch.setattr(dashboard._SummaryEncoding, "payload", forbidden)
    endpoint = _endpoint(dashboard.create_app(), "/api/reports/summary")
    response = endpoint(request(headers={"accept-encoding": "gzip", "if-none-match": tag}))
    assert response.status_code == 304 and not response.body


def test_idle_worker_does_not_scan_new_files_until_a_reader_returns(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor

    monkeypatch.setenv("HYENA_REPORTS_DIR", str(tmp_path))
    monkeypatch.setenv("HYENA_DASHBOARD_ALLOW_ANONYMOUS", "1")
    monkeypatch.setattr(dashboard, "BACKGROUND_REFRESH_SECONDS", 0.02)
    monkeypatch.setenv(dashboard.REFRESH_MIN_SECONDS_VARIABLE, "0")
    _write_report(tmp_path, "one.json")
    refreshed = threading.Event()
    refresh = dashboard._ReportCache.refresh
    calls = []

    def counted_refresh(cache, **kwargs):
        refresh(cache, **kwargs)
        calls.append(1)

    publish = dashboard.PublishedViews.publish

    def completed_publish(view, *args):
        publish(view, *args)
        refreshed.set()  # The refreshed index is now visible to readers.

    monkeypatch.setattr(dashboard._ReportCache, "refresh", counted_refresh)
    monkeypatch.setattr(dashboard.PublishedViews, "publish", completed_publish)
    app = dashboard.create_app()
    endpoint = _endpoint(app, "/api/dashboard/overview")

    async def wait_for_refresh():
        for _ in range(200):
            if refreshed.is_set():
                return
            await asyncio.sleep(0.005)
        pytest.fail("requested refresh never completed")

    async def exercise():
        async with app.router.lifespan_context(app):
            await wait_for_refresh()
            await asyncio.sleep(0.06)
            assert len(calls) == 1
            _write_report(tmp_path, "two.json")
            await asyncio.sleep(0.06)
            assert len(calls) == 1  # No readers: no recurring scans/index work.
            refreshed.clear()
            with ThreadPoolExecutor(max_workers=5) as pool:
                list(pool.map(lambda _: endpoint(request({"period": "all"})), range(5)))
            await wait_for_refresh()
            assert len(calls) == 2
            assert json.loads(endpoint(request({"period": "all"})).body)["stats"]["reports"] == 2
            await asyncio.sleep(0.06)
            assert len(calls) == 2

    asyncio.run(exercise())


def test_javascript_comparison_skips_without_node(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda _: None)
    with pytest.raises(pytest.skip.Exception, match=r"requires Node\.js"):
        test_queries_match_existing_javascript_model()


def test_discovery_cache_tracks_review_and_registry_changes():
    from tests.apps.test_dashboard_insights import mal, report

    source = report("first", name="example")
    index = QueryIndex([source])
    empty = {"status": "available", "records": []}
    initial = index.discovery_insights({"period": "all"}, {}, empty)
    assert initial["candidate_packages"] == 1
    reviewed = index.discovery_insights(
        {"period": "all"},
        {"first": ("completed", "confirmed_malicious", "2026-09-04T00:00:00Z")},
        empty,
    )
    assert reviewed["confirmed_packages"] == 1
    false_positive = index.discovery_insights(
        {"period": "all"},
        {"first": ("completed", "false_positive", "2026-09-05T00:00:00Z")},
        empty,
    )
    assert false_positive["cases_total"] == 0
    registered = index.discovery_insights(
        {"period": "all"}, {}, {"status": "available", "records": [mal()]}
    )
    assert registered["confirmed_packages"] == 1
    assert initial["confirmed_packages"] == 0


def _queue_rows():
    from hyena_dashboard_api.queries import queue_sampled

    base = dict(
        name="demo",
        ecosystem="npm",
        version="1",
        sha256="a" * 64,
        filename="demo.tgz",
        dast_profile="dast 1",
        created_at="2026-10-08T00:00:00+00:00",
        collected_at="2026-10-08T00:00:00+00:00",
        raw_label="suspicious",
        review_status="pending",
        review_outcome=None,
        sast_outcome="succeeded",
        dast_outcome="skipped",
        limitations=[],
        error_stages=[],
    )
    result = [
        dict(base, report_id="mal", name="m", final_label="malicious", review_priority="high"),
        dict(
            base,
            report_id="hi",
            name="h",
            final_label="suspicious",
            review_priority="high",
            review_score=3,
        ),
        dict(
            base,
            report_id="top",
            name="t",
            final_label="suspicious",
            review_priority="high",
            review_score=9,
        ),
        dict(base, report_id="mid", name="n", final_label="suspicious", review_priority="normal"),
    ]
    sampled = next(
        f"low-{i}"
        for i in range(10_000)
        if queue_sampled({"report_id": f"low-{i}", "review_priority": "low"})
    )
    unsampled = next(
        f"low-{i}"
        for i in range(10_000)
        if not queue_sampled({"report_id": f"low-{i}", "review_priority": "low"})
    )
    result += [
        dict(
            base,
            report_id="ie-q",
            name="q",
            final_label="insufficient_evidence",
            review_priority="normal",
        ),
        dict(
            base,
            report_id="ie",
            name="i",
            final_label="insufficient_evidence",
            review_priority=None,
        ),
        dict(base, report_id=sampled, name="s", final_label="suspicious", review_priority="low"),
        dict(base, report_id=unsampled, name="u", final_label="suspicious", review_priority="low"),
    ]
    return result, sampled, unsampled


def test_the_review_queue_leaves_low_out_except_its_sample():
    rows_, sampled, unsampled = _queue_rows()
    index = QueryIndex(rows_)
    f = {"period": "all", "review": "required", "sort": "priority"}
    queue = index.query("reports", {**f, "queue": "main"}, {}, 1, 100)
    ids = [r["report_id"] for r in queue["items"]]
    assert ids == ["mal", "top", "hi", "ie-q", "mid", sampled]
    assert queue["stats"]["required"] == 6
    # Queued insufficient_evidence reports are reviewed with the suspicious ones.
    tab = index.query(
        "reports", {**f, "queue": "main", "analysis_verdict": "suspicious"}, {}, 1, 100
    )
    assert "ie-q" in [r["report_id"] for r in tab["items"]]
    assert "ie" not in [r["report_id"] for r in tab["items"]]
    assert queue["stats"]["outsideQueue"] == 0
    assert queue["outside_queue"] == 1
    low = index.query("reports", {**f, "review": "all", "queue": "low"}, {}, 1, 100)
    assert [r["report_id"] for r in low["items"]] == [unsampled]
    # Without the parameter nothing is left out: the label is unchanged.
    every = index.query("reports", {"period": "all", "verdict": "suspicious"}, {}, 1, 100)
    assert len(every["items"]) == 5
    assert next(r for r in queue["items"] if r["report_id"] == sampled)["queue_sampled"]


def test_the_sample_is_about_one_percent_and_never_moves():
    from hyena_dashboard_api.queries import queue_sampled

    def sample():
        rows = ({"report_id": f"r{i}", "review_priority": "low"} for i in range(20_000))
        return [r["report_id"] for r in rows if queue_sampled(r)]

    picked = sample()
    assert 150 < len(picked) < 250
    assert picked == sample()
    assert not queue_sampled({"report_id": picked[0], "review_priority": "normal"})


def test_the_suspicious_label_is_shown_split_by_the_queue():
    rows_, sampled, unsampled = _queue_rows()
    index = QueryIndex(rows_)
    f = {"period": "all"}
    queued = index.query("reports", {**f, "verdict": "suspicious_queue"}, {}, 1, 100)
    low = index.query("reports", {**f, "verdict": "suspicious_low"}, {}, 1, 100)
    every = index.query("reports", {**f, "verdict": "suspicious"}, {}, 1, 100)
    assert {r["report_id"] for r in queued["items"]} == {"hi", "top", "mid", sampled}
    assert [r["report_id"] for r in low["items"]] == [unsampled]
    assert len(every["items"]) == 5
    assert queued["scope"]["suspiciousSplit"] == {"suspicious_queue": 4, "suspicious_low": 1}

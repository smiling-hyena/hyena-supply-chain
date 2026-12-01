"""Prepared public pages and report projections preserve content and stay bounded."""

from __future__ import annotations

import asyncio
import json
import time

import pytest
from fastapi import HTTPException, Request
from hyena_dashboard_api import app as dashboard
from hyena_dashboard_api.admin import visitor_may
from hyena_dashboard_api.published_views import PublishedViews
from hyena_dashboard_api.report_projection import load_overview_report
from hyena_dashboard_api.report_views import ReportViews

from tests.apps.test_dashboard_api import _endpoint, _write_report


def public_views():
    return {
        "overview": {
            "total_reports": 1,
            "items": [
                {
                    "report_id": "synthetic",
                    "ecosystem": "npm",
                    "name": "<tag>",
                    "final_reason": "</script><script>synthetic</script>",
                    "final_label": "suspicious",
                    "version": "1.0",
                }
            ],
            "trend": [],
            "insights": {"registrations": {"records": []}},
        },
        "reports": {"items": []},
        "packages": {"groups": []},
    }


def test_persisted_public_bootstrap_keeps_age_and_escapes_script_and_html(tmp_path):
    path = tmp_path / "public.json"
    cache = PublishedViews(path, "synthetic-root")
    cache.publish(public_views(), time.time() - 120)
    restored = PublishedViews(path, "synthetic-root")
    overview = restored.view("overview")
    assert overview is not None and overview["snapshot_age_seconds"] >= 120
    template = (
        b'<script id="hyena-bootstrap" type="application/json">null</script>'
        b"<main><!-- overview-bootstrap --></main>"
    )
    html = restored.document(template)
    assert b"data-server-overview" in html
    assert b"&lt;tag&gt;" in html
    assert b"</script><script>synthetic" not in html
    assert b"\\u003c/script>" in html
    assert PublishedViews(path, "different-root").data is None
    path.write_text("invalid JSON")
    assert PublishedViews(path, "synthetic-root").document(template) == template


def test_prepared_views_never_answer_a_different_filter_or_page():
    cache = PublishedViews(None, "test")
    assert cache.matches("overview", {"period": "all", "insights": "registrations"}, 1, 4)
    assert not cache.matches("overview", {"period": "all"}, 1, 4)
    assert cache.matches("reports", {"period": "30", "eco": "all"}, 1, 10)
    for filters, page, limit in [
        ({"period": "all"}, 1, 10),
        ({"eco": "pypi"}, 1, 10),
        ({"q": "synthetic"}, 1, 10),
        ({"verdict": "malicious"}, 1, 10),
        ({}, 2, 10),
        ({}, 1, 50),
    ]:
        assert not cache.matches("reports", filters, page, limit)


def test_report_overview_preserves_rationale_but_does_not_keep_evidence(tmp_path):
    _write_report(tmp_path, "one.json")
    path = tmp_path / "one.json"
    original = json.loads(path.read_text())
    projected = load_overview_report(path)
    assert projected["final_verdict"]["rationale"] == original["final_verdict"]["rationale"]
    assert projected["artifact"]["package"] == original["artifact"]["package"]
    assert "signals" not in projected["sast_signals"]
    assert "signals" not in projected["dast_signals"]
    assert "adjudication_records" not in projected
    assert path.read_text() == json.dumps(original, ensure_ascii=False, indent=2) + "\n"


def test_report_view_cache_requires_the_validated_file_version(tmp_path, monkeypatch):
    _write_report(tmp_path, "one.json")
    path = tmp_path / "one.json"
    cache = ReportViews()
    stat = path.stat()
    expected = (stat.st_size, stat.st_mtime_ns)
    first = cache.overview(path, expected)
    monkeypatch.setattr(
        "hyena_dashboard_api.report_views.load_overview_report",
        lambda path: pytest.fail("a cached projection was parsed again"),
    )
    assert cache.overview(path, expected) is first
    path.write_bytes(path.read_bytes() + b" ")
    with pytest.raises(OSError, match="since validation"):
        cache.overview(path, expected)


def test_overview_read_permission_does_not_enable_download_or_writes():
    assert visitor_may("GET", "/api/reports/synthetic/overview")
    assert not visitor_may("POST", "/api/reports/synthetic/overview")
    assert not visitor_may("GET", "/api/reports/synthetic/download")


def test_background_prepares_real_html_and_summary_endpoint(tmp_path, monkeypatch):
    reports = tmp_path / "reports"
    reports.mkdir()
    _write_report(reports, "one.json")
    record = json.loads((reports / "one.json").read_text())
    monkeypatch.setenv("HYENA_REPORTS_DIR", str(reports))
    monkeypatch.setenv("HYENA_DASHBOARD_SUMMARY_CACHE", str(tmp_path / "cache.json"))
    monkeypatch.setenv(dashboard.DASHBOARD_ANONYMOUS_VARIABLE, "1")
    monkeypatch.setattr(
        dashboard, "get_team_mal_records", lambda: {"status": "available", "records": []}
    )
    app = dashboard.create_app()

    async def check():
        async with app.router.lifespan_context(app):
            html = b""
            for _ in range(200):
                html = (await _endpoint(app, "/")(Request({"type": "http", "headers": []}))).body
                if b"data-server-overview" in html:
                    break
                await asyncio.sleep(0.01)
            assert b"data-server-overview" in html
            assert record["artifact"]["package"]["name"].encode() in html
            # The public landing is published before per-report files finish building.
            # Follow the endpoint's preparing response instead of assuming both finish
            # in one scheduler tick (coverage on CI makes this ordering visible).
            for _ in range(500):
                try:
                    value = _endpoint(app, "/api/reports/{report_id}/overview")(record["report_id"])
                    break
                except HTTPException as error:
                    assert error.status_code == 503
                    assert error.headers == {"Retry-After": "1", "X-Hyena-Preparing": "1"}
                    await asyncio.sleep(0.01)
            else:
                pytest.fail("report display never became ready")
            assert value["final_verdict"]["rationale"] == record["final_verdict"]["rationale"]
            full = _endpoint(app, "/api/reports/{report_id}")(record["report_id"])
            assert value["evidence_basis"] == full["evidence_basis"]

    asyncio.run(check())

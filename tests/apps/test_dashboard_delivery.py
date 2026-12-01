"""Public responses stay independent of report work and preserve lazy evidence."""

from __future__ import annotations

import gzip
import json
import shutil
from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest
from fastapi import FastAPI, Response
from hyena_dashboard_api import admin
from hyena_dashboard_api import app as dashboard
from hyena_dashboard_api.published_views import PublishedViews
from hyena_dashboard_api.report_display import DisplayPending, ReportDisplay
from sqlalchemy.orm import sessionmaker

from tests.apps.test_dashboard_api import _get, _write_report
from tests.apps.test_dashboard_instant_views import public_views


def test_anonymous_public_reads_do_not_need_a_worker_but_protected_routes_stay_closed(monkeypatch):
    app = FastAPI()

    @app.get("/")
    async def landing():
        return Response("synthetic landing")

    async def unavailable_worker(*args):
        pytest.fail("an anonymous request queued session work")

    monkeypatch.setattr(admin, "run_in_threadpool", unavailable_worker)
    admin.install_account_login(
        app, load_report=lambda _: None, sessions=sessionmaker(), alert=lambda _: None
    )
    assert _get(app, "/") == (200, b"synthetic landing")
    assert _get(app, "/api/private")[0] == 401
    assert _get(app, "/api/reports/synthetic/download")[0] == 401
    calls = []

    async def resolve_worker(function):
        calls.append(function)
        return None

    monkeypatch.setattr(admin, "run_in_threadpool", resolve_worker)
    assert _get(app, "/api/private", {"Cookie": f"{admin.SESSION_COOKIE}=synthetic"})[0] == 401
    assert len(calls) == 1


def test_prepared_html_is_reused_and_invalidated_with_its_public_view(tmp_path, monkeypatch):
    cache = PublishedViews(tmp_path / "public.json", "synthetic")
    cache.set_template(
        b'<script id="hyena-bootstrap" type="application/json">null</script>'
        b"<!-- overview-bootstrap -->"
    )
    cache.publish(public_views(), 1234)
    first = cache.document()
    encoded = cache.encoded_document()
    assert encoded is not None and gzip.decompress(encoded[0]) == first
    monkeypatch.setattr(
        cache, "_render_document", lambda *_: pytest.fail("HTML rebuilt during read")
    )
    assert cache.document() is first
    assert cache.encoded_document() == encoded
    cache.data = None
    assert b"data-server-overview" not in cache.document()
    assert cache.encoded_document() is None


def test_report_parts_survive_restart_and_load_original_code_only_when_requested(tmp_path):
    _write_report(tmp_path, "one.json")
    path = tmp_path / "one.json"
    original = json.loads(path.read_bytes())
    signal = original["sast_signals"]["signals"][0]
    signal["payload"]["code_contexts"] = [
        {
            "location": "synthetic.js",
            "excerpt": "synthetic line\n" * 3000,
            "line_start": 1,
            "match_start": 1,
            "match_end": 1,
        }
    ]
    path.write_text(json.dumps(original))
    expected = path.stat().st_size, path.stat().st_mtime_ns
    cache = ReportDisplay(tmp_path / "views", dashboard._load_report)
    cache.prepare(path, expected, "synthetic-basis")
    part = json.loads(cache.read(path, expected, "sast"))
    assert part["final_verdict"] == original["final_verdict"]
    assert part["evidence_basis"] == "synthetic-basis"
    assert "signals" not in part["dast_signals"]
    assert "code_contexts" not in part["sast_signals"]["signals"][0]["payload"]
    assert part["sast_signals"]["signals"][0]["display_details"]
    # The DAST view names the rule that decided on the sandbox's records; the SAST view does not.
    assert "adjudication_records" not in part
    dast = json.loads(cache.read(path, expected, "dast"))
    assert dast["adjudication_records"] == original.get("adjudication_records", [])
    restored = ReportDisplay(
        tmp_path / "views", lambda _: pytest.fail("original parsed after restart")
    )
    full_signal = json.loads(restored.read(path, expected, "signal", signal_id=signal["signal_id"]))
    assert {key: full_signal[key] for key in signal} == signal
    assert full_signal["display_source"] == "sast"
    assert restored.read(path, expected, "sast") == cache.read(path, expected, "sast")
    with pytest.raises(KeyError):
        restored.read(path, expected, "signal", signal_id="missing")
    path.write_bytes(path.read_bytes() + b" ")
    with pytest.raises(OSError, match="since validation"):
        restored.read(path, expected, "sast")


def test_prepared_report_reads_do_not_wait_for_another_report_build(tmp_path):
    _write_report(tmp_path, "one.json")
    _write_report(tmp_path, "two.json")
    first, second = tmp_path / "one.json", tmp_path / "two.json"

    def stamp(path):
        return path.stat().st_size, path.stat().st_mtime_ns

    entered, release = Event(), Event()

    def loader(path):
        if path == second:
            entered.set()
            assert release.wait(3)
        return dashboard._load_report(path)

    cache = ReportDisplay(tmp_path / "views", loader)
    cache.prepare(first, stamp(first))
    try:
        with pytest.raises(DisplayPending):
            cache.read(second, stamp(second), "overview")
        assert entered.wait(2)
        with ThreadPoolExecutor(max_workers=1) as reader:
            value = reader.submit(cache.read, first, stamp(first), "overview").result(timeout=1)
        assert json.loads(value)["report_id"]
    finally:
        release.set()
        cache.close()


def test_oversized_display_part_is_skipped_alone(tmp_path, monkeypatch):
    _write_report(tmp_path, "one.json")
    path = tmp_path / "one.json"
    expected = path.stat().st_size, path.stat().st_mtime_ns
    cache = ReportDisplay(tmp_path / "views", dashboard._load_report)
    cache.prepare(path, expected)
    overview_size = len(cache.read(path, expected, "overview"))
    sast_size = len(cache.read(path, expected, "sast"))
    shutil.rmtree(tmp_path / "views")
    monkeypatch.setattr(
        "hyena_dashboard_api.report_display.MAX_FILE_BYTES", max(overview_size, sast_size)
    )
    cache = ReportDisplay(tmp_path / "views", dashboard._load_report)
    cache.prepare(path, expected)
    assert json.loads(cache.read(path, expected, "overview"))["report_id"]
    with pytest.raises(ValueError, match="budget"):
        cache.read(path, expected, "decision")


def test_display_retention_prunes_its_own_old_versions(tmp_path, monkeypatch):
    monkeypatch.setattr("hyena_dashboard_api.report_display.MAX_REPORTS", 1)
    cache = ReportDisplay(tmp_path / "views", dashboard._load_report)
    for name in ("one.json", "two.json"):
        _write_report(tmp_path, name)
        path = tmp_path / name
        cache.prepare(path, (path.stat().st_size, path.stat().st_mtime_ns))
    assert len(list((tmp_path / "views").glob("*/ready.json"))) == 1
    assert (tmp_path / "one.json").exists() and (tmp_path / "two.json").exists()


def test_selected_code_resolves_shared_sast_context_without_expanding_the_tab(tmp_path):
    _write_report(tmp_path, "shared.json")
    path = tmp_path / "shared.json"
    original = json.loads(path.read_bytes())
    finding = original["sast_signals"]["signals"][0]
    finding["payload"].pop("code_contexts", None)
    finding["payload"]["context_highlights"] = [
        {
            "id": "shared-code",
            "match_start": 7,
            "match_end": 8,
            "highlight_start": 2,
            "highlight_end": 3,
        }
    ]
    summary = {
        **finding,
        "signal_id": "00000000-0000-4000-8000-000000000111",
        "signal_type": "sast-summary",
        "evidence": [],
        "payload": {
            "code_contexts": [
                {
                    "id": "shared-code",
                    "location": "synthetic.js",
                    "line_start": 5,
                    "excerpt": "synthetic shared code\n" * 1000,
                }
            ]
        },
    }
    original["sast_signals"]["signals"].append(summary)
    before = json.dumps(original).encode()
    path.write_bytes(before)
    stamp = path.stat().st_size, path.stat().st_mtime_ns
    cache = ReportDisplay(tmp_path / "views", dashboard._load_report)
    cache.prepare(path, stamp)
    tab = json.loads(cache.read(path, stamp, "sast"))
    assert all("code_contexts" not in item["payload"] for item in tab["sast_signals"]["signals"])
    selected = json.loads(cache.read(path, stamp, "signal", signal_id=finding["signal_id"]))
    code = selected["payload"]["code_contexts"][0]
    assert code["excerpt"] == summary["payload"]["code_contexts"][0]["excerpt"]
    assert (code["match_start"], code["match_end"], code["highlight_start"]) == (7, 8, 2)
    assert path.read_bytes() == before

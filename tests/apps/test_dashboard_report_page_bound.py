"""`/api/reports` bounds what one client can make the viewer hold .

A client paging through full reports every few seconds with review-queue filters the
endpoint does not have had them dropped without a word, and the overlapping pages
could exhaust the host's memory.
"""

from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest
from fastapi import HTTPException
from hyena_dashboard_api import app as dashboard
from hyena_dashboard_api import cli
from starlette.requests import Request

from tests.apps.test_dashboard_api import _endpoint, _write_report


def _request(query: str = "") -> Request:
    return Request(
        {
            "type": "http",
            "method": "GET",
            "headers": [],
            "path": "/api/reports",
            "query_string": query.encode(),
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


def test_a_filter_the_endpoint_does_not_have_is_refused(reports_dir: Path) -> None:
    """A request with such a filter: it used to get the newest reports of every kind."""

    handler = _endpoint(dashboard.create_app(), "/api/reports")

    with pytest.raises(HTTPException) as refused:
        handler(
            _request("human_review_status=required&sort=priority&limit=200&period=30"),
            limit=200,
        )

    assert refused.value.status_code == 400
    assert "human_review_status" in refused.value.detail
    assert "period" in refused.value.detail
    assert "/api/dashboard/reports" in refused.value.detail


def test_limit_and_offset_are_still_accepted(reports_dir: Path) -> None:
    handler = _endpoint(dashboard.create_app(), "/api/reports")

    payload = json.loads(handler(_request("limit=10&offset=0"), limit=10, offset=0).body)

    assert payload["total"] == 1
    assert len(payload["items"]) == 1


def test_a_second_page_waits_for_the_first_and_then_is_told_to_come_back(
    reports_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started = threading.Event()
    release = threading.Event()
    real_page = dashboard._ReportCache.page

    def slow_page(self, offset: int, limit: int):
        started.set()
        release.wait(10)
        return real_page(self, offset, limit)

    monkeypatch.setattr(dashboard._ReportCache, "page", slow_page)
    monkeypatch.setattr(dashboard, "REPORT_PAGE_WAIT_SECONDS", 0.1)
    handler = _endpoint(dashboard.create_app(), "/api/reports")
    first: list[object] = []
    worker = threading.Thread(target=lambda: first.append(handler(_request())))
    worker.start()
    assert started.wait(10)

    with pytest.raises(HTTPException) as busy:
        handler(_request())

    release.set()
    worker.join(10)
    assert busy.value.status_code == 503
    assert busy.value.headers == {"Retry-After": dashboard.REPORT_PAGE_RETRY_AFTER}
    # The first page finished, and the slot is free again for the next one.
    assert json.loads(first[0].body)["total"] == 1  # type: ignore[attr-defined]
    assert json.loads(handler(_request()).body)["total"] == 1


def test_a_page_that_fails_frees_the_slot(
    reports_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def failing_page(self, offset: int, limit: int):
        raise MemoryError

    handler = _endpoint(dashboard.create_app(), "/api/reports")
    monkeypatch.setattr(dashboard._ReportCache, "page", failing_page)
    with pytest.raises(MemoryError):
        handler(_request())
    monkeypatch.undo()
    monkeypatch.setenv(dashboard.DASHBOARD_ANONYMOUS_VARIABLE, "1")
    monkeypatch.setenv("HYENA_REPORTS_DIR", str(reports_dir))

    assert json.loads(handler(_request()).body)["total"] == 1


def test_the_viewer_caps_its_memory_when_asked(monkeypatch: pytest.MonkeyPatch) -> None:
    capped: list[int] = []
    monkeypatch.setattr(cli, "limit_memory", lambda megabytes: capped.append(megabytes) or True)
    monkeypatch.setattr(cli.uvicorn, "run", lambda *a, **k: None)

    monkeypatch.setattr("sys.argv", ["hyena-dashboard-api", "--memory-limit-mb", "3584"])
    cli.main()
    monkeypatch.setattr("sys.argv", ["hyena-dashboard-api"])
    cli.main()

    assert capped == [3584]


def test_a_negative_memory_cap_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli.uvicorn, "run", lambda *a, **k: None)
    monkeypatch.setattr("sys.argv", ["hyena-dashboard-api", "--memory-limit-mb", "-1"])

    with pytest.raises(SystemExit) as refused:
        cli.main()

    assert refused.value.code == 2

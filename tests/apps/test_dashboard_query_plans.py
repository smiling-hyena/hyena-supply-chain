"""Pagination and snapshot refresh must not repeat whole-history work on the request path."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest
from hyena_dashboard_api import app as dashboard
from hyena_dashboard_api import queries
from hyena_dashboard_api.insights import overview_insights
from hyena_dashboard_api.queries import QueryIndex

from tests.apps.test_dashboard_api import _endpoint, _write_report
from tests.apps.test_dashboard_contention import request
from tests.apps.test_dashboard_insights import mal, report
from tests.apps.test_dashboard_queries import rows


def test_pages_and_report_context_share_filtering_and_aggregates(monkeypatch):
    index = QueryIndex(rows())
    filters = {"period": "all", "eco": "all", "group": "reports", "sort": "newest"}
    calls = []
    original = index.select

    def selected(*args, **kwargs):
        calls.append("filter")
        return original(*args, **kwargs)

    monkeypatch.setattr(index, "select", selected)
    summarize = queries.summarize
    monkeypatch.setattr(
        queries, "summarize", lambda values: calls.append("aggregate") or summarize(values)
    )
    first = index.query("reports", filters, {}, 1, 10)
    assert calls == ["filter", "aggregate"]
    second = index.query("reports", {**filters, "page": "2"}, {}, 2, 10)
    context = index.query(
        "context",
        {"period": "all", "eco": "all", "date_basis": "created"},
        {},
        1,
        10,
        first["items"][0]["report_id"],
    )
    assert calls == ["filter", "aggregate"]
    assert first["stats"] == second["stats"] == context["scope"]
    assert {r["report_id"] for r in first["items"]}.isdisjoint(
        r["report_id"] for r in second["items"]
    )


def test_filter_counts_stay_independent_of_page_and_sort_and_review_changes():
    index = QueryIndex(rows())
    f = {"period": "all", "verdict": "malicious", "review": "pending"}
    first = index.query("reports", f, {}, 1, 2)
    second = index.query("reports", {**f, "sort": "oldest"}, {}, 2, 2)
    assert first["stats"] == second["stats"]
    assert first["facets"]["reports"] >= first["stats"]["reports"]
    rid = first["items"][0]["report_id"]
    reviews = {rid: ("completed", "false_positive", "2026-10-01T00:00:00Z")}
    after = index.query("reports", f, reviews, 1, 2)
    assert after["total"] == first["total"] - 1
    assert rid not in [r["report_id"] for r in after["items"]]
    assert index.query("reports", f, {}, 1, 2) == first


def test_new_snapshot_prepares_active_views_with_new_counts(monkeypatch):
    initial = rows()
    previous = QueryIndex(initial)
    filters = {"period": "all"}
    before = previous.query("reports", filters, {}, 1, 10)
    added = {**initial[0], "report_id": "added", "created_at": "2026-10-01T00:00:00Z"}
    changed = previous.updated([added, *initial], {"added"})
    assert changed is not None
    changed.warm_from(previous)
    monkeypatch.setattr(changed, "select", lambda *a: pytest.fail("published view repeated a scan"))
    after = changed.query("reports", filters, {}, 1, 10)
    page2 = changed.query("reports", filters, {}, 2, 10)
    assert after["total"] == before["total"] + 1
    assert after["items"][0]["report_id"] == "added"
    assert page2["stats"] == after["stats"]
    assert previous.query("reports", filters, {}, 1, 10) == before


def test_warming_does_not_keep_an_abandoned_view_active_forever(monkeypatch):
    previous = QueryIndex(rows())
    monkeypatch.setattr(queries.time, "monotonic", lambda: 100.0)
    previous.query("reports", {"period": "all"}, {}, 1, 10)
    fresh = QueryIndex(rows())
    monkeypatch.setattr(queries.time, "monotonic", lambda: 150.0)
    fresh.warm_from(previous)
    assert next(iter(fresh._recent_queries.values()))[0] == 100.0
    later = QueryIndex(rows())
    monkeypatch.setattr(queries.time, "monotonic", lambda: 100.0 + queries.ACTIVE_QUERY_SECONDS + 1)
    monkeypatch.setattr(later, "_query", lambda *a: pytest.fail("warmed an expired query"))
    later.warm_from(fresh)
    assert not later._responses


def test_failed_optional_warmup_leaves_the_new_index_usable(monkeypatch):
    old = QueryIndex(rows())
    old.query("reports", {"period": "all"}, {}, 1, 10)
    fresh = QueryIndex(rows())
    original = fresh._query

    def fail(*args):
        raise MemoryError

    monkeypatch.setattr(fresh, "_query", fail)
    fresh.warm_from(old)
    assert not fresh._inflight
    monkeypatch.setattr(fresh, "_query", original)
    assert fresh.query("reports", {"period": "all"}, {}, 1, 10)["total"] == len(rows())


@pytest.mark.parametrize(
    "filters",
    [
        {"period": "all"},
        {"period": "all", "eco": "pypi"},
        {"period": "custom", "from": "2026-09-01", "to": "2026-09-30"},
    ],
)
def test_registration_projection_matches_full_insights_without_scanning_other_packages(filters):
    fixture = [report(), {**report(), "report_id": "second", "created_at": "2026-09-25T00:00:00Z"}]
    fixture += [
        {**report(), "report_id": f"unrelated-{i}", "name": f"unrelated-{i}"} for i in range(100)
    ]
    registry = {
        "status": "available",
        "records": [mal(), {**mal(), "id": "withdrawn", "withdrawn": True}],
    }
    review = {fixture[0]["report_id"]: ("completed", "confirmed_malicious", "2026-10-01T00:00:00Z")}
    index = QueryIndex(fixture)
    expected = overview_insights(index.reviewed(review), filters, registry)["registrations"]

    class NoWholeHistory(list):
        def __iter__(self):
            pytest.fail("landing registrations scanned whole history")

    index.rows = NoWholeHistory(index.rows)
    actual = index.registration_insights(filters, review, registry)
    assert actual == {"registrations": expected}


def test_selection_caches_are_bounded_and_can_be_released():
    index = QueryIndex(rows())
    for n in range(30):
        index.query("reports", {"period": "all", "q": str(n)}, {}, 1, 10)
    assert len(index._selections) <= queries.SELECTION_CACHE_ENTRIES
    assert len(index._orders) <= queries.SELECTION_CACHE_ENTRIES
    assert len(index._reviewed_rows) <= 1
    assert len(index._recent_queries) <= 2
    index.clear_query_caches()
    assert not index._responses and not index._selections and not index._orders


def test_landing_can_request_only_registration_insights(tmp_path, monkeypatch):
    monkeypatch.setenv("HYENA_REPORTS_DIR", str(tmp_path))
    monkeypatch.setenv(dashboard.DASHBOARD_ANONYMOUS_VARIABLE, "1")
    _write_report(tmp_path, "one.json")
    monkeypatch.setattr(
        dashboard, "get_team_mal_records", lambda: {"status": "available", "records": []}
    )
    app = dashboard.create_app()
    endpoint = _endpoint(app, "/api/dashboard/overview")
    original = QueryIndex.discovery_insights

    def no_full_insights(*args, **kwargs):
        pytest.fail("landing requested unused discovery and latency calculations")

    monkeypatch.setattr(QueryIndex, "discovery_insights", no_full_insights)
    thin = json.loads(endpoint(request({"period": "all", "insights": "registrations"})).body)
    assert set(thin["insights"]) == {"registrations"}
    monkeypatch.setattr(QueryIndex, "discovery_insights", original)
    full = json.loads(endpoint(request({"period": "all"})).body)
    assert thin["insights"]["registrations"] == full["insights"]["registrations"]
    assert "latency" in full["insights"]


def test_review_mapping_mutation_cannot_reuse_a_stale_projection():
    index = QueryIndex(rows())
    reviews: dict[str, Any] = {}
    original = copy.deepcopy(index.query("reports", {"period": "all"}, reviews, 1, 10))
    rid = next(r["report_id"] for r in index.rows if r["final_label"] == "malicious")
    reviews[rid] = ("completed", "false_positive")
    revised = index.query("reports", {"period": "all"}, reviews, 1, 10)
    assert revised["stats"]["counted"]["malicious"] == original["stats"]["counted"]["malicious"] - 1


def test_recent_analysis_tracks_visible_registrations_without_duplicate_packages(monkeypatch):
    monkeypatch.setenv(dashboard.DASHBOARD_ANONYMOUS_VARIABLE, "1")
    fixture = [
        report(f"recent-{i}", name=f"fixture-{i}", created_at=f"2026-09-{29 - i:02}T00:00:00Z")
        for i in range(10)
    ]
    fixture.append({**fixture[0], "report_id": "older-run", "created_at": "2026-09-28T23:00:00Z"})
    index = QueryIndex(fixture)
    monkeypatch.setattr(
        dashboard._ReportCache, "refresh", lambda self: setattr(self, "index", index)
    )
    registry = {"status": "available", "records": []}
    monkeypatch.setattr(dashboard, "get_team_mal_records", lambda: registry)
    endpoint = _endpoint(dashboard.create_app(), "/api/dashboard/overview")
    for status, count, expected in [
        ("available", 6, 6),
        ("available", 7, 7),
        ("available", 9, 9),
        ("partial", 2, 3),
        ("unavailable", 7, 3),
        ("available", 0, 3),
    ]:
        records = [mal(f"MAL-2026-{11000 + i}") for i in range(count)]
        registry.update(
            status=status,
            records=records + records[:1] + [mal("MAL-2026-11999", withdrawn=True)],
        )
        result = json.loads(endpoint(request({"period": "all", "insights": "registrations"})).body)
        assert [row["report_id"] for row in result["items"]] == [
            f"recent-{i}" for i in range(expected)
        ]

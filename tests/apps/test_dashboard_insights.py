"""Overview cohorts must not turn reanalysis, review or missing clocks into detections."""

from copy import deepcopy

import pytest
from hyena_dashboard_api.insights import overview_insights

ALL = {"period": "all"}
EMPTY_REGISTRY = {"status": "available", "records": []}


def report(report_id="first", **changes):
    return {
        "report_id": report_id,
        "ecosystem": "npm",
        "name": "example",
        "version": "1.0",
        "sha256": "a",
        "filename": "example.tgz",
        "final_label": "suspicious",
        "final_reason": "Recorded reason.",
        "created_at": "2026-09-02T00:00:10Z",
        "verdict_at": "2026-09-02T00:00:05Z",
        "collected_at": "2026-09-02T00:00:02Z",
        "published_at": "2026-09-02T00:00:00Z",
        "review_status": "pending",
        "review_outcome": None,
        "is_live_collection": True,
        **changes,
    }


def mal(record_id="MAL-team-1", **changes):
    return {
        "id": record_id,
        "ecosystem": "npm",
        "name": "example",
        "versions": ["1.0"],
        "published_at": "2026-09-03T00:00:00Z",
        "withdrawn": None,
        **changes,
    }


def test_first_flag_uses_all_history_before_period_and_input_is_unchanged():
    rows = [
        report(),
        report("again", created_at="2026-09-20T00:00:00Z", verdict_at="2026-09-20T00:00:00Z"),
    ]
    before = deepcopy(rows)
    result = overview_insights(
        rows, {"period": "custom", "from": "2026-09-19", "to": "2026-09-21"}, EMPTY_REGISTRY
    )
    assert result["cases_total"] == 0
    assert result["candidate_packages"] == 0
    assert result["latency"]["measured"] == 0
    assert rows == before


def test_review_never_crosses_hash_and_package_counts_do_not_double():
    rows = [
        report("a"),
        report(
            "b",
            sha256="b",
            verdict_at="2026-09-03T00:00:00Z",
            review_status="completed",
            review_outcome="confirmed_malicious",
        ),
    ]
    result = overview_insights(rows, ALL, EMPTY_REGISTRY)
    assert result["confirmed_packages"] == 1
    assert result["candidate_packages"] == 0
    cases = {c["report_id"]: c for c in result["cases"]}
    assert cases["a"]["confirmation"] is None
    assert cases["b"]["confirmation"] == "human"
    assert cases["b"]["first_detection_at"] == "2026-09-03T00:00:00+00:00"
    recent = overview_insights(
        rows, {"period": "custom", "from": "2026-09-03", "to": "2026-09-03"}, EMPTY_REGISTRY
    )
    assert recent["confirmed_packages"] == 0
    assert recent["cases_total"] == 1
    assert recent["trend"][0]["packages"] == 0


def test_latest_false_positive_excludes_only_same_target_and_unknown_hash_stays_separate():
    rows = [
        report("old"),
        report(
            "review",
            final_label="benign",
            review_status="completed",
            review_outcome="false_positive",
            created_at="2026-09-03T00:00:00Z",
        ),
        report("other-version", version="2.0"),
        report("other-hash", sha256="b"),
        report("no-hash", sha256=None),
        report(
            "no-hash-fp", sha256=None, review_status="completed", review_outcome="false_positive"
        ),
    ]
    result = overview_insights(rows, ALL, EMPTY_REGISTRY)
    assert {c["report_id"] for c in result["cases"]} == {"other-version", "other-hash", "no-hash"}
    assert result["excluded_false_positive_targets"] == 2
    assert result["candidate_packages"] == 1


def test_mal_requires_active_exact_version_and_available_registry():
    rows = [report(), report("second", version="2.0", sha256="b")]
    records = [
        mal(url="https://example.invalid/MAL-team-1"),
        mal("withdrawn", versions=["2.0"], withdrawn="2026-09-04T00:00:00Z"),
        mal("range", versions=[">=2.0"]),
        mal("bad-shape", versions="2.0"),
    ]
    result = overview_insights(rows, ALL, {"status": "available", "records": records})
    cases = {c["version"]: c for c in result["cases"]}
    assert cases["1.0"]["confirmation"] == "mal"
    assert cases["1.0"]["mal_ids"] == ["MAL-team-1"]
    assert cases["1.0"]["mal_records"] == [
        {
            "id": "MAL-team-1",
            "url": "https://example.invalid/MAL-team-1",
            "published_at": "2026-09-03T00:00:00Z",
        }
    ]
    assert cases["2.0"]["confirmation"] is None
    unavailable = overview_insights(rows, ALL, {"status": "unavailable", "records": records})
    assert all(
        c["mal_status"] == "unknown" and c["confirmation"] is None for c in unavailable["cases"]
    )
    assert unavailable["registrations"]["total"] is None


def test_latency_preserves_zero_missing_bad_order_and_non_live_exclusions():
    rows = [
        report(
            "zero",
            name="zero",
            verdict_at="2026-09-02T00:00:00Z",
            collected_at="2026-09-02T00:00:00Z",
        ),
        report("missing", name="missing", published_at=None),
        report("bad", name="bad", collected_at="2026-09-03T00:00:00Z"),
        report("benchmark", name="benchmark", is_live_collection=False),
        report("unknown-source", name="unknown-source", is_live_collection=None),
    ]
    for row in rows:
        row.update(review_status="completed", review_outcome="confirmed_malicious")
    rows.append(report("unconfirmed", name="unconfirmed"))
    result = overview_insights(rows, ALL, EMPTY_REGISTRY)
    latency = result["latency"]
    assert latency["median_seconds"] == latency["p90_seconds"] == 0
    assert latency["measured"] == 1
    assert latency["missing"] == 1
    assert latency["excluded_not_live"] == 2
    assert latency["invalid_order"] == 1
    assert latency["excluded"] == 4
    assert latency["excluded_unconfirmed"] == 1
    assert sum(t["latency_measured"] for t in result["trend"]) == 1
    case = next(c for c in result["cases"] if c["report_id"] == "bad")
    assert case["publication_to_detection_seconds"] is None


def test_manual_confirmation_has_no_automatic_detection_and_fallback_is_explicit():
    rows = [
        report(
            "manual",
            name="manual",
            final_label="benign",
            review_status="completed",
            review_outcome="confirmed_malicious",
        ),
        report("fallback", name="fallback", verdict_at=None),
        report("undated", name="undated", verdict_at=None, created_at=None),
    ]
    result = overview_insights(rows, ALL, EMPTY_REGISTRY)
    assert result["manual_confirmed_without_detection_packages"] == 1
    assert result["missing_first_detection_targets"] == 1
    assert result["cases_total"] == 1
    assert result["cases"][0]["detection_time_fallback"] is True
    assert result["cases"][0]["detection_time_source"] == "created_at"
    assert result["cases"][0]["publication_to_detection_seconds"] == 10


def test_case_limit_does_not_limit_stats_and_new_packages_deduplicate_versions():
    rows = [
        report(
            str(i),
            name=f"package-{i}",
            verdict_at=f"2026-09-02T00:00:{i:02}Z",
            collected_at="2026-09-02T00:00:00Z",
        )
        for i in range(10)
    ]
    rows.append(
        report(
            "another-version",
            name="package-0",
            version="2.0",
            sha256="b",
            collected_at="2026-09-02T00:00:00Z",
            verdict_at="2026-09-02T00:00:00Z",
        )
    )
    for row in rows:
        row.update(review_status="completed", review_outcome="confirmed_malicious")
    result = overview_insights(rows, ALL, EMPTY_REGISTRY)
    assert len(result["cases"]) == 8
    assert result["cases_total"] == 11
    assert result["confirmed_packages"] == 10
    assert result["candidate_packages"] == 0
    assert result["latency"]["measured"] == 11
    assert result["latency"]["median_seconds"] == 4
    assert result["latency"]["p90_seconds"] == 8
    assert result["trend"][0]["packages"] == 10


def test_registry_period_uses_publication_day_and_kst_boundary():
    records = [
        mal("in", published_at="2026-09-02T15:00:00Z"),
        mal("out", published_at="2026-09-02T14:59:59Z"),
        mal("unknown", published_at=None),
        mal("pypi", ecosystem="pypi"),
    ]
    rows = [report(verdict_at="2026-09-02T15:00:00Z")]
    result = overview_insights(
        rows,
        {"period": "custom", "from": "2026-09-03", "to": "2026-09-03", "eco": "npm"},
        {"status": "available", "records": records},
    )
    assert result["registrations"]["total"] == 3
    assert result["registrations"]["period_total"] == 1
    assert result["registrations"]["records"][0]["id"] == "in"
    assert result["registrations"]["missing_published_at"] == 1
    assert result["confirmed_packages"] == 1


def test_review_update_time_takes_precedence_over_report_creation_order():
    rows = [
        report(
            "older-report-new-review",
            review_status="completed",
            review_outcome="false_positive",
            review_updated_at="2026-09-20T00:00:00Z",
        ),
        report(
            "newer-report-old-review",
            created_at="2026-09-10T00:00:00Z",
            review_status="completed",
            review_outcome="confirmed_malicious",
            review_updated_at="2026-09-11T00:00:00Z",
        ),
    ]
    result = overview_insights(rows, ALL, EMPTY_REGISTRY)
    assert result["cases_total"] == 0
    assert result["excluded_false_positive_targets"] == 1
    rows[0]["review_outcome"] = "confirmed_malicious"
    rows[1]["review_outcome"] = "false_positive"
    result = overview_insights(rows, ALL, EMPTY_REGISTRY)
    assert result["cases"][0]["confirmation_report_id"] == "older-report-new-review"
    assert result["confirmed_packages"] == 1


def test_latency_only_uses_the_confirmed_target_not_other_hashes():
    rows = [
        report("candidate-fast", sha256="a", verdict_at="2026-09-02T00:00:03Z"),
        report(
            "confirmed-slow",
            sha256="b",
            verdict_at="2026-09-02T00:00:30Z",
            review_status="completed",
            review_outcome="confirmed_malicious",
        ),
    ]
    result = overview_insights(rows, ALL, EMPTY_REGISTRY)
    assert result["latency"]["median_seconds"] == 30
    assert result["latency"]["measured"] == 1
    assert result["latency"]["excluded_unconfirmed"] == 1
    assert result["trend"][0]["latency_median_seconds"] == 30
    mal_result = overview_insights([report()], ALL, {"status": "available", "records": [mal()]})
    assert mal_result["latency"]["measured"] == 1


def test_registration_counts_active_unique_ids_and_preserves_feed_state():
    records = [mal(), mal(), mal("withdrawn", withdrawn="2026-09-04T00:00:00Z")]
    registry = {
        "status": "partial",
        "checked_at": "2026-09-05T00:00:00Z",
        "stale": True,
        "records": records,
    }
    registrations = overview_insights([], ALL, registry)["registrations"]
    assert registrations["status"] == "partial"
    assert registrations["checked_at"] == registry["checked_at"]
    assert registrations["stale"] is True
    assert registrations["total"] == registrations["period_total"] == 1
    assert registrations["withdrawn_total"] == 1
    assert any(r["withdrawn"] for r in registrations["records"])


@pytest.mark.parametrize(
    "lower,upper",
    [
        ("2026-09-03", "2026-09-01"),
        ("2026-02-30", "2026-09-01"),
        ("20260901", "2026-09-30"),
        ("2026-09-01T00:00:00Z", "2026-09-30"),
        (None, "2026-09-30"),
        ("bad", "also-bad"),
    ],
)
def test_invalid_custom_ranges_expose_no_data(lower, upper):
    result = overview_insights(
        [report()],
        {"period": "custom", "from": lower, "to": upper},
        {"status": "available", "records": [mal()]},
    )
    assert result["period"]["valid"] is False
    assert result["period"]["error"] == "invalid_date_range"
    assert result["cases"] == []
    assert result["registrations"]["records"] == []
    assert result["trend"] == []
    assert result["latency"]["median_seconds"] is None


def test_confirmed_cases_remain_visible_before_candidate_limit():
    rows = [report(f"candidate-{n}", name=f"candidate-{n}") for n in range(12)]
    rows.append(
        report(
            "confirmed",
            name="confirmed",
            verdict_at="2026-09-01T00:00:05Z",
            review_status="completed",
            review_outcome="confirmed_malicious",
        )
    )
    result = overview_insights(rows, ALL, EMPTY_REGISTRY)
    assert len(result["cases"]) == 8
    assert result["cases"][0]["report_id"] == "confirmed"
    assert result["cases_total"] == 13


def test_registry_links_are_bound_to_known_reports_and_exact_version():
    rows = [report("matching"), report("other-version", version="2.0")]
    record = mal(report_ids=["not-in-this-dashboard"], url="https://example.invalid/MAL-team-1")
    result = overview_insights(rows, ALL, {"status": "available", "records": [record]})
    assert result["registrations"]["records"][0]["report_ids"] == ["matching"]
    assert record["report_ids"] == ["not-in-this-dashboard"]


def test_report_time_fallback_is_visible_but_not_a_measured_detection_latency():
    result = overview_insights(
        [report(verdict_at=None, review_status="completed", review_outcome="confirmed_malicious")],
        ALL,
        EMPTY_REGISTRY,
    )
    assert result["cases"][0]["detection_time_fallback"] is True
    assert result["cases"][0]["latency_status"] == "missing"
    assert result["latency"]["measured"] == 0
    assert result["latency"]["median_seconds"] is None

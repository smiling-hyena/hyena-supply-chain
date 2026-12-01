"""The incrementally maintained query index must equal a freshly built one."""

from __future__ import annotations

import copy
import gzip
import json
import logging
import os
import random
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from hyena_dashboard_api import app as dashboard
from hyena_dashboard_api.queries import QueryIndex

from tests.apps.test_dashboard_api import _endpoint, _request, _write_report

Row = dict[str, Any]
LABELS = ["malicious", "benign", "suspicious", "insufficient_evidence", None, "inconclusive"]


def make_row(rng: random.Random, serial: int, packages: int = 12) -> Row:
    day = rng.randint(1, 28)
    return dict(
        report_id=f"r-{serial:07}",
        name=f"pkg-{rng.randrange(packages)}",
        ecosystem=rng.choice(["npm", "pypi"]),
        version=str(rng.randrange(3)),
        sha256=rng.choice(["a" * 64, "b" * 64, None]),
        filename="x.tgz",
        dast_profile=rng.choice(["p1", "p2"]),
        # Few distinct instants so ties for "latest" happen.
        created_at=rng.choice([None, f"2026-09-{day:02}T{rng.randrange(3):02}:00:00+00:00"]),
        collected_at=rng.choice([None, f"2026-09-{day:02}T00:00:00+00:00"]),
        final_label=rng.choice(LABELS),
        raw_label=rng.choice(LABELS),
        risk_score=rng.choice([None, 0.1, 0.5, 0.9]),
        review_status=rng.choice(["pending", "completed", "in_progress", "not_required"]),
        review_outcome=rng.choice(["false_positive", "confirmed_malicious", None]),
        evidence_basis="weak_signals",
        review_priority=rng.choice(["high", "low", None]),
        sast_outcome="succeeded",
        dast_outcome=rng.choice(["skipped", "succeeded"]),
        limitations=[],
        error_stages=[],
    )


def snapshot_of(index: QueryIndex, ids: list[str], reviews: Row) -> str:
    out: list[Any] = []
    base = {"period": "all"}
    for f in (
        base,
        {**base, "eco": "npm"},
        {**base, "date_basis": "collected"},
        {"period": "custom", "from": "2026-09-05", "to": "2026-09-20"},
    ):
        out.append(index.query("overview", f, reviews, 1, 5))
    for sort in ("newest", "oldest", "priority", "risk_desc", "risk_asc"):
        for page in (1, 2):
            out.append(index.query("reports", {**base, "sort": sort}, reviews, page, 7))
    out.append(index.query("reports", {**base, "review": "pending", "q": "pkg-1"}, reviews, 1, 9))
    out.append(index.query("reports", {**base, "recency": "latest"}, reviews, 1, 50))
    for page in (1, 2):
        out.append(index.query("packages", base, reviews, page, 4))
    for rid in ids:
        out.append(index.query("context", base, reviews, 1, 5, rid))
    out.append(index.query("context", base, reviews, 1, 5, "missing-id"))
    return json.dumps(out, sort_keys=True, default=str)


def assert_same(inc: QueryIndex, rows: list[Row], rng: random.Random) -> None:
    fresh = QueryIndex(rows)
    assert inc.rows == fresh.rows
    assert all(inc.by_id[r["report_id"]] is r for r in inc.rows)
    assert inc.by_id == fresh.by_id
    assert dict(inc.packages) == dict(fresh.packages)
    assert inc.latest_ids == fresh.latest_ids
    assert inc.missing_collected == fresh.missing_collected
    ids = [r["report_id"] for r in rng.sample(rows, min(5, len(rows)))]
    reviews = {r["report_id"]: ("completed", "false_positive", "t") for r in rows[::7]}
    assert snapshot_of(inc, ids, reviews) == snapshot_of(fresh, ids, reviews)


@pytest.mark.parametrize("seed", range(20))
def test_incremental_index_equals_fresh_build(seed: int) -> None:
    rng = random.Random(seed)
    serial = 0
    rows: list[Row] = []
    for _ in range(60):
        serial += 1
        rows.append(make_row(rng, serial))
    index = QueryIndex(rows)
    for _ in range(12):
        delta: set[str] = set()
        new_rows = [dict(r) for r in rows]
        for _ in range(rng.randint(1, 8)):
            op = rng.choice(["add", "add", "change", "remove", "move", "noop"])
            if op == "add":
                serial += 1
                row = make_row(rng, serial)
                new_rows.insert(rng.randint(0, len(new_rows)), row)
                delta.add(row["report_id"])
            elif new_rows and op != "noop":
                i = rng.randrange(len(new_rows))
                rid = new_rows[i]["report_id"]
                if op == "remove":
                    del new_rows[i]
                elif op == "change":
                    # A revised report keeps its id; identity fields may move it elsewhere.
                    new_rows[i] = {**make_row(rng, serial), "report_id": rid}
                else:
                    new_rows.insert(rng.randint(0, len(new_rows)), new_rows.pop(i))
                delta.add(rid)
        before = copy.deepcopy(index.rows)
        updated = index.updated(new_rows, delta)
        assert updated is not None
        assert index.rows == before, "the previous snapshot must not change"
        assert_same(updated, new_rows, rng)
        index, rows = updated, new_rows


def test_updated_refuses_an_inconsistent_delta() -> None:
    rng = random.Random(1)
    rows = [make_row(rng, i) for i in range(10)]
    index = QueryIndex(rows)
    assert index.updated(rows[1:], set()) is None  # A missing row is not in the delta.
    assert index.updated([*rows, dict(rows[0])], {rows[0]["report_id"]}) is None  # Duplicate id.


def test_updated_shares_untouched_rows_only() -> None:
    rng = random.Random(2)
    rows = [make_row(rng, i, packages=40) for i in range(200)]
    index = QueryIndex(rows)
    new = make_row(rng, 999, packages=40)
    updated = index.updated([new, *rows], {new["report_id"]})
    assert updated is not None
    touched = (new["ecosystem"], new["name"])
    for key, members in updated.packages.items():
        if key != touched:
            assert members is index.packages[key]
        else:
            old = index.packages.get(key, [])
            assert all(a is not b for a in members for b in old)


# The app wiring: which entries count as a delta.


@pytest.fixture(autouse=True)
def local_viewer(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(dashboard.DASHBOARD_ANONYMOUS_VARIABLE, "1")


@pytest.fixture
def reports_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "reports"
    directory.mkdir()
    monkeypatch.setenv("HYENA_REPORTS_DIR", str(directory))
    monkeypatch.setattr(dashboard, "INCREMENTAL_MAX_FRACTION", 1.0)
    return directory


def refresh_line(caplog: pytest.LogCaptureFixture) -> str:
    lines = [r.getMessage() for r in caplog.records if "index_refresh_ms" in r.getMessage()]
    return lines[-1]


def rows_equal_fresh(cache: dashboard._ReportCache) -> None:
    assert cache.index.rows == QueryIndex(cache._summary_rows).rows


def test_refresh_is_incremental_and_matches_full(
    reports_dir: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    for i in range(4):
        _write_report(reports_dir, f"{i}.json")
    cache = dashboard._ReportCache()
    cache.refresh(force=True)
    assert "mode=full" in refresh_line(caplog)
    before = cache.index
    _write_report(reports_dir, "new.json")
    cache.refresh(force=True)
    line = refresh_line(caplog)
    assert "mode=incremental" in line and "delta_rows=1" in line
    assert cache.index is not before and len(before.rows) == 4
    assert len(cache.index.rows) == 5
    rows_equal_fresh(cache)


def test_removed_report_leaves_the_index(
    reports_dir: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    for i in range(4):
        _write_report(reports_dir, f"{i}.json")
    cache = dashboard._ReportCache()
    cache.refresh(force=True)
    gone = cache._summary_rows[0]["report_id"]
    (reports_dir / cache._filenames[gone]).unlink()
    cache.refresh(force=True)
    assert "mode=incremental" in refresh_line(caplog)
    assert gone not in cache.index.by_id and len(cache.index.rows) == 3
    rows_equal_fresh(cache)


def test_gzip_rename_is_not_a_change(reports_dir: Path, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)
    for i in range(3):
        _write_report(reports_dir, f"{i}.json")
    cache = dashboard._ReportCache()
    cache.refresh(force=True)
    before = cache.index
    source = reports_dir / "1.json"
    stamp = source.stat().st_mtime_ns
    packed = reports_dir / "1.json.gz"
    packed.write_bytes(gzip.compress(source.read_bytes()))
    os.utime(packed, ns=(stamp, stamp))
    source.unlink()
    cache.refresh(force=True)
    line = refresh_line(caplog)
    assert "parsed_reports=0" in line and "delta_rows=0" in line
    assert cache.index is before
    assert "1.json.gz" in cache._names


def test_large_delta_falls_back_to_full(
    reports_dir: Path, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    caplog.set_level(logging.INFO)
    monkeypatch.setattr(dashboard, "INCREMENTAL_MAX_FRACTION", 0.05)
    for i in range(4):
        _write_report(reports_dir, f"{i}.json")
    cache = dashboard._ReportCache()
    cache.refresh(force=True)
    _write_report(reports_dir, "new.json")
    cache.refresh(force=True)
    assert "mode=full" in refresh_line(caplog)
    rows_equal_fresh(cache)


def test_changed_file_replaces_its_row(reports_dir: Path, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)
    for i in range(3):
        _write_report(reports_dir, f"{i}.json")
    cache = dashboard._ReportCache()
    cache.refresh(force=True)
    old_id = json.loads((reports_dir / "0.json").read_text())["report_id"]
    _write_report(reports_dir, "0.json")  # Same file name, new report.
    cache.refresh(force=True)
    assert "mode=incremental" in refresh_line(caplog)
    assert old_id not in cache.index.by_id and len(cache.index.rows) == 3
    rows_equal_fresh(cache)


# The refresh spacing.


def test_refresh_spacing(monkeypatch: pytest.MonkeyPatch) -> None:
    pause = dashboard.BACKGROUND_REFRESH_SECONDS
    assert dashboard.next_refresh_at(100.0, 105.0, 90.0) == 190.0
    assert dashboard.next_refresh_at(100.0, 105.0, 0.0) == 105.0 + pause
    # A refresh that ran longer than the spacing waits only the background pause.
    assert dashboard.next_refresh_at(0.0, 120.0, 90.0) == 120.0 + pause
    monkeypatch.delenv(dashboard.REFRESH_MIN_SECONDS_VARIABLE, raising=False)
    assert dashboard.refresh_min_seconds() == 90.0
    monkeypatch.setenv(dashboard.REFRESH_MIN_SECONDS_VARIABLE, "0")
    assert dashboard.refresh_min_seconds() == 0.0
    monkeypatch.setenv(dashboard.REFRESH_MIN_SECONDS_VARIABLE, "30")
    assert dashboard.refresh_min_seconds() == 30.0
    for bad in ("x", "-1", "nan"):
        monkeypatch.setenv(dashboard.REFRESH_MIN_SECONDS_VARIABLE, bad)
        assert dashboard.refresh_min_seconds() == 90.0


def test_first_load_is_not_delayed(reports_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Without a lifespan the direct path refreshes at once whatever the spacing says."""

    monkeypatch.setenv(dashboard.REFRESH_MIN_SECONDS_VARIABLE, "3600")
    _write_report(reports_dir, "one.json")
    app = dashboard.create_app()
    payload = json.loads(_endpoint(app, "/api/reports")(_request()).body)
    assert payload["total"] == 1


def benchmark(total: int = 90_000, delta: int = 20) -> tuple[float, float]:
    rng = random.Random(0)
    rows = [make_row(rng, i, packages=total // 3) for i in range(total)]
    started = time.perf_counter()
    index = QueryIndex(rows)
    full = time.perf_counter() - started
    new_rows = [make_row(rng, total + i, packages=total // 3) for i in range(delta)]
    merged = [*new_rows, *rows]
    started = time.perf_counter()
    updated = index.updated(merged, {r["report_id"] for r in new_rows})
    incremental = time.perf_counter() - started
    assert updated is not None and len(updated.rows) == total + delta
    return full, incremental


def test_benchmark_smoke() -> None:
    full, incremental = benchmark(3000, 5)
    assert full > 0 and incremental > 0


if __name__ == "__main__":
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 90_000
    f, i = benchmark(n)
    print(f"rows={n} delta=20 full_rebuild_s={f:.3f} incremental_s={i:.3f} speedup={f / i:.1f}x")

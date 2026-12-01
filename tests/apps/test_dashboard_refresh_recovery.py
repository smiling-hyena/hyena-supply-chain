"""Memory failures must not freeze refreshes or leave detail readers waiting."""

from __future__ import annotations

import asyncio
import copy
import gzip
import json
import logging
import threading
import tracemalloc
import weakref
from collections import OrderedDict
from collections.abc import Callable
from concurrent.futures import Future
from pathlib import Path
from typing import Any

import pytest
from fastapi import HTTPException
from hyena_contracts import AnalysisReport
from hyena_dashboard_api import app as dashboard

from tests.apps.test_dashboard_api import _endpoint, _request, _write_report


def test_summary_refresh_releases_each_model_before_reading_the_next(
    reports_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_report(reports_dir, "two.json")
    original = dashboard._load_report
    references = []

    def load(path: Path) -> AnalysisReport:
        assert all(reference() is None for reference in references), (
            "the previous full report is still retained"
        )
        model = original(path)
        references.append(weakref.ref(model))
        return model

    monkeypatch.setattr(dashboard, "_load_report", load)
    cache = dashboard._ReportCache()
    cache.refresh(force=True)
    assert cache.total == 2
    assert len(references) == 2
    assert all(reference() is None for reference in references)


def test_tiny_compressed_file_cannot_pin_an_oversized_model(
    reports_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(dashboard.DETAIL_CACHE_MB_VARIABLE, "1")
    source = reports_dir / "one.json"
    data = json.loads(source.read_bytes())
    data["artifact"]["metadata"]["synthetic_padding"] = "x" * 700_000
    packed = source.with_suffix(".json.gz")
    packed.write_bytes(gzip.compress(json.dumps(data).encode()))
    assert packed.stat().st_size < 10_000
    cache = dashboard._ParsedReports()
    entry = cache.entry(packed)
    assert entry.model.artifact.metadata["synthetic_padding"] == "x" * 700_000
    assert entry.size > 1024 * 1024
    assert not cache._entries and cache._bytes == 0


def test_detail_budget_reserves_space_for_the_response_dictionary(reports_dir: Path) -> None:
    cache = dashboard._ParsedReports()
    entry = cache.entry(reports_dir / "one.json")
    payload = entry.report()
    measured = dashboard._retained_size(entry.model, 128 * 1024 * 1024) + dashboard._retained_size(
        payload, 128 * 1024 * 1024
    )
    assert measured <= entry.size == cache._bytes


@pytest.mark.parametrize("compressed", [False, True])
def test_oversized_detail_is_refused_before_model_expansion(
    reports_dir: Path, monkeypatch: pytest.MonkeyPatch, compressed: bool
) -> None:
    monkeypatch.setattr(dashboard, "MAX_DETAIL_SOURCE_BYTES", 1024)
    path = reports_dir / "oversized.json"
    raw = b" " * 1025
    if compressed:
        path = path.with_suffix(".json.gz")
        raw = gzip.compress(raw)
    path.write_bytes(raw)
    with pytest.raises(HTTPException) as error:
        dashboard._load_report(path)
    assert error.value.status_code == 413


def test_original_download_does_not_parse_or_serialize_the_report(
    reports_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = dashboard.create_app()
    listed = _endpoint(app, "/api/dashboard/reports")(_request(), page=1, limit=10)
    report_id = json.loads(listed.body)["items"][0]["report_id"]
    expected = reports_dir / "one.json"
    monkeypatch.setattr(
        dashboard, "_load_report", lambda *a: pytest.fail("download parsed a report")
    )
    monkeypatch.setattr(dashboard._ReportCache, "refresh", lambda *a, **k: None)
    response = _endpoint(app, "/api/reports/{report_id}/download")(report_id)
    assert Path(response.path) == expected
    assert "attachment" in response.headers["content-disposition"]
    expected.write_bytes(b'{"unvalidated":true}')
    with pytest.raises(HTTPException) as changed:
        _endpoint(app, "/api/reports/{report_id}/download")(report_id)
    assert changed.value.status_code == 404


def test_restart_serves_saved_snapshot_while_new_report_cannot_be_parsed(
    reports_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cached = dashboard._ReportCache()
    cached._written_at = -dashboard.SUMMARY_CACHE_WRITE_SECONDS
    cached.refresh(force=True)
    _write_report(reports_dir, "later.json")

    def fail(path):
        raise MemoryError

    monkeypatch.setattr(dashboard, "_load_report", fail)
    app = dashboard.create_app()
    handler = _endpoint(app, "/api/dashboard/reports")

    async def run():
        async with app.router.lifespan_context(app):
            for _ in range(100):
                try:
                    body = json.loads(handler(_request(), page=1, limit=10).body)
                    assert body["total"] == 1
                    return
                except HTTPException as exc:
                    assert exc.status_code == 503
                    await asyncio.sleep(0.01)
            pytest.fail("saved snapshot was not available")

    asyncio.run(run())


@pytest.fixture
def reports_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "reports"
    directory.mkdir()
    monkeypatch.setenv("HYENA_REPORTS_DIR", str(directory))
    monkeypatch.setenv(dashboard.DASHBOARD_ANONYMOUS_VARIABLE, "1")
    monkeypatch.setenv("HYENA_DASHBOARD_SUMMARY_CACHE", str(tmp_path / "summary-cache.json"))
    _write_report(directory, "one.json")
    return directory


@pytest.mark.parametrize("error", [MemoryError, OSError, ValueError])
def test_failed_persistence_keeps_new_snapshot_and_backs_off(
    reports_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    error: type[Exception],
) -> None:
    cache = dashboard._ReportCache()
    cache._written_at = -dashboard.SUMMARY_CACHE_WRITE_SECONDS
    cache.refresh(force=True)
    path = reports_dir.parent / "summary-cache.json"
    before = path.read_bytes()
    cache._written_at = -dashboard.SUMMARY_CACHE_WRITE_SECONDS  # Make the next write due.
    writes = []
    real_encode = json.JSONEncoder.encode

    def fail_after_partial_write(encoder: json.JSONEncoder, value: Any) -> str:
        if isinstance(value, tuple) and len(value) == 4 and isinstance(value[3], dict):
            writes.append(1)
            raise error("private report contents must not enter diagnostics")
        return real_encode(encoder, value)

    monkeypatch.setattr(json.JSONEncoder, "encode", fail_after_partial_write)
    _write_report(reports_dir, "two.json")
    candidate = copy.copy(cache)
    with caplog.at_level(logging.WARNING, logger="hyena_dashboard_api.app"):
        candidate.refresh(force=True)
    assert candidate.total == 2
    assert cache.total == 1
    assert candidate.summary_etag != cache.summary_etag
    assert candidate.index.query("reports", {"period": "all"}, {}, 1, 10)["total"] == 2
    assert path.read_bytes() == before
    assert not path.with_name(f".{path.name}.tmp").exists()
    assert f"dashboard summary cache write failed: {error.__name__}" in caplog.text
    assert "private report contents" not in caplog.text

    # Another new report must publish without attempting the same failed write again.
    _write_report(reports_dir, "three.json")
    following = copy.copy(candidate)
    following.refresh(force=True)
    assert following.total == 3
    assert writes == [1]
    assert following._written_at == candidate._written_at > 0

    # Once the retry interval elapses, the next changed snapshot may persist again.
    following._written_at -= dashboard.SUMMARY_CACHE_WRITE_SECONDS
    _write_report(reports_dir, "four.json")
    following.refresh(force=True)
    assert following.total == 4
    assert writes == [1, 1]


def test_background_warmup_publishes_even_when_persistence_runs_out_of_memory(
    reports_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    writes = []

    def fail(*args: Any) -> None:
        writes.append(1)
        raise MemoryError

    monkeypatch.setattr(dashboard._ReportCache, "_write_summary_cache", staticmethod(fail))
    monkeypatch.setattr(dashboard, "SUMMARY_CACHE_WRITE_SECONDS", 0.0)
    app = dashboard.create_app()
    handler = _endpoint(app, "/api/dashboard/reports")

    async def wait_for_snapshot() -> dict[str, Any]:
        while True:
            try:
                return json.loads(handler(_request(), page=1, limit=10).body)
            except HTTPException as exc:
                assert exc.status_code == 503
                await asyncio.sleep(0.01)

    async def run() -> None:
        async with app.router.lifespan_context(app):
            body = await asyncio.wait_for(wait_for_snapshot(), timeout=5)
            assert body["total"] == 1

    asyncio.run(run())
    assert writes == [1]


def test_summary_cache_streams_with_bounded_extra_memory_and_same_schema(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "summary-cache.json"
    monkeypatch.setenv("HYENA_DASHBOARD_SUMMARY_CACHE", str(path))
    entries = {
        f'{i}-"korean"\\n.json': (
            123,
            456,
            789.125,
            {
                "report_id": str(i),
                "evidence_basis": "weak_signals",
                "final_reason": '挤岅 "楸梩" \\\n' * 1024,
            },
        )
        for i in range(1000)
    }
    tracemalloc.start()
    try:
        dashboard._ReportCache._write_summary_cache(tmp_path, entries)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert path.stat().st_size > 6_000_000
    assert peak < 1024 * 1024, "serializing a cache must not allocate another whole copy"
    stored = json.loads(path.read_text(encoding="utf-8"))
    assert stored == {
        "root": str(tmp_path),
        "row_version": dashboard.SUMMARY_ROW_VERSION,
        "entries": {name: list(value) for name, value in entries.items()},
    }
    assert dashboard._ReportCache._read_summary_cache(tmp_path) == entries
    dashboard._ReportCache._write_summary_cache(tmp_path, {})
    assert json.loads(path.read_text(encoding="utf-8")) == {
        "root": str(tmp_path),
        "row_version": dashboard.SUMMARY_ROW_VERSION,
        "entries": {},
    }


def paired_calls(
    monkeypatch: pytest.MonkeyPatch,
    call: Callable[[], Any],
    started: threading.Event,
    release: threading.Event,
) -> tuple[list[Any], list[BaseException]]:
    """Ensure the follower joined the first flight before allowing it to finish."""
    waiting = threading.Event()

    class ObservedFuture(Future[Any]):
        def result(self, timeout: float | None = None) -> Any:
            waiting.set()
            return super().result(timeout)

    monkeypatch.setattr(dashboard, "Future", ObservedFuture)
    values: list[Any] = []
    errors: list[BaseException] = []

    def run() -> None:
        try:
            values.append(call())
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=run, daemon=True) for _ in range(2)]
    try:
        threads[0].start()
        assert started.wait(5)
        threads[1].start()
        assert waiting.wait(5)
    finally:
        release.set()
        for thread in threads:
            if thread.ident is not None:
                thread.join(5)
    assert all(not thread.is_alive() for thread in threads), "a follower was left waiting"
    return values, errors


@pytest.mark.parametrize("disabled", [None, "entries", "bytes"])
def test_simultaneous_detail_loads_share_even_an_uncached_report(
    reports_dir: Path, monkeypatch: pytest.MonkeyPatch, disabled: str | None
) -> None:
    if disabled is not None:
        variable = (
            dashboard.DETAIL_CACHE_ENTRIES_VARIABLE
            if disabled == "entries"
            else dashboard.DETAIL_CACHE_MB_VARIABLE
        )
        monkeypatch.setenv(variable, "0")
    path = reports_dir / "one.json"
    cache = dashboard._ParsedReports()
    real = dashboard._load_report
    started, release = threading.Event(), threading.Event()
    reads = []

    def load(path: Path) -> AnalysisReport:
        reads.append(path)
        started.set()
        assert release.wait(5)
        return real(path)

    monkeypatch.setattr(dashboard, "_load_report", load)
    values, errors = paired_calls(monkeypatch, lambda: cache.entry(path), started, release)
    assert errors == []
    assert len(reads) == 1
    assert values[0] is values[1]
    assert cache._inflight == {}
    assert len(cache._entries) == (1 if disabled is None else 0)
    again = cache.entry(path)
    assert (again is values[0]) == (disabled is None)


@pytest.mark.parametrize("phase", ["load", "publication"])
def test_detail_failure_releases_every_waiter_and_can_retry(
    reports_dir: Path, monkeypatch: pytest.MonkeyPatch, phase: str
) -> None:
    path = reports_dir / "one.json"
    cache = dashboard._ParsedReports()
    started, release = threading.Event(), threading.Event()
    failed = False
    real = dashboard._load_report

    class FailOnce(OrderedDict):
        def __setitem__(self, key: Any, value: Any) -> None:
            nonlocal failed
            if not failed:
                failed = True
                raise MemoryError("cache publication")
            super().__setitem__(key, value)

    if phase == "publication":
        cache._entries = FailOnce()

    def load(path: Path) -> AnalysisReport:
        nonlocal failed
        started.set()
        assert release.wait(5)
        if phase == "load" and not failed:
            failed = True
            raise MemoryError("report parsing")
        return real(path)

    monkeypatch.setattr(dashboard, "_load_report", load)
    values, errors = paired_calls(monkeypatch, lambda: cache.entry(path), started, release)
    assert values == []
    assert len(errors) == 2 and all(isinstance(exc, MemoryError) for exc in errors)
    assert cache._inflight == {}
    assert cache.entry(path).model.report_id is not None
    assert cache._bytes == cache.entry(path).size > path.stat().st_size


def test_slow_old_revision_does_not_block_or_replace_the_new_revision(
    reports_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = reports_dir / "one.json"
    cache = dashboard._ParsedReports()
    real_stat = Path.stat
    old_started, new_finished, release = threading.Event(), threading.Event(), threading.Event()
    values: list[dashboard._ParsedReports.Entry] = []
    errors: list[BaseException] = []
    stats = []

    def stat(source: Path, **kwargs: Any) -> Any:
        observed = real_stat(source, **kwargs)
        if source == path and threading.current_thread().name == "old-report":
            stats.append(1)
            if len(stats) == 2:
                # The first reader has already parsed and observed its old file stamp.
                # Let the replacement publish before that old observation returns.
                old_started.set()
                assert release.wait(5)
        return observed

    def run(*, fresh: bool = False) -> None:
        try:
            values.append(cache.entry(path))
        except BaseException as exc:
            errors.append(exc)
        finally:
            if fresh:
                new_finished.set()

    monkeypatch.setattr(Path, "stat", stat)
    old = threading.Thread(target=run, name="old-report", daemon=True)
    new = threading.Thread(target=run, kwargs={"fresh": True}, daemon=True)
    try:
        old.start()
        assert old_started.wait(5)
        _write_report(reports_dir, "one.json")
        new.start()
        assert new_finished.wait(5), "an old load held the global cache lock"
    finally:
        release.set()
        old.join(5)
        if new.ident is not None:
            new.join(5)
    assert errors == []
    assert len(values) == 2
    assert values[0].model.report_id != values[1].model.report_id
    assert cache.entry(path) is values[0]
    assert len(cache._entries) == 1
    assert cache._bytes == cache.entry(path).size > path.stat().st_size


@pytest.mark.parametrize("fails", [False, True])
def test_payload_build_is_shared_and_failure_can_retry(
    reports_dir: Path, monkeypatch: pytest.MonkeyPatch, fails: bool
) -> None:
    path = reports_dir / "one.json"
    entry = dashboard._ParsedReports().entry(path)
    real = AnalysisReport.model_dump
    started, release = threading.Event(), threading.Event()
    dumps = []

    def dump(model: AnalysisReport, **kwargs: Any) -> dict[str, Any]:
        dumps.append(1)
        started.set()
        assert release.wait(5)
        if fails and len(dumps) == 1:
            raise MemoryError("payload serialization")
        return real(model, **kwargs)

    monkeypatch.setattr(AnalysisReport, "model_dump", dump)
    values, errors = paired_calls(monkeypatch, entry.report, started, release)
    assert dumps == [1]
    if fails:
        assert values == []
        assert len(errors) == 2 and all(isinstance(exc, MemoryError) for exc in errors)
    else:
        assert errors == []
        assert values[0] is values[1]
    payload = entry.report()
    assert payload["report_id"] == str(entry.model.report_id)
    assert "evidence_basis" in payload
    assert len(dumps) == (2 if fails else 1)

"""A failed optional response cache must not strand requests waiting for one query."""

from __future__ import annotations

import threading
from collections import OrderedDict
from typing import Any

import pytest
from hyena_dashboard_api.queries import QueryIndex


@pytest.mark.parametrize("failure", [MemoryError, RuntimeError])
def test_publication_failure_releases_waiters_and_allows_another_query(
    monkeypatch: pytest.MonkeyPatch, failure: type[Exception]
) -> None:
    index = QueryIndex([])
    entered, release, waiter_entered = threading.Event(), threading.Event(), threading.Event()
    computations: list[int] = []

    class UnavailableCache(OrderedDict):
        def __setitem__(self, key: Any, value: Any) -> None:
            raise failure("synthetic cache publication failure")

    def compute(*args: object, **kwargs: object) -> dict[str, int]:
        computations.append(1)
        entered.set()
        assert release.wait(5)
        return {"total": 4}

    monkeypatch.setattr(index, "_responses", UnavailableCache())
    monkeypatch.setattr(index, "_query", compute)
    results: list[dict[str, Any]] = []
    errors: list[BaseException] = []

    def call() -> None:
        try:
            results.append(index.query("reports", {}, {}, 1, 10))
        except BaseException as exc:
            errors.append(exc)

    leader = threading.Thread(target=call, daemon=True)
    follower = threading.Thread(target=call, daemon=True)
    leader.start()
    assert entered.wait(5)
    flight = next(iter(index._inflight.values()))
    original_wait = flight.done.wait

    def wait(timeout: float | None = None) -> bool:
        waiter_entered.set()
        return original_wait(timeout)

    monkeypatch.setattr(flight.done, "wait", wait)
    follower.start()
    try:
        assert waiter_entered.wait(5)
    finally:
        release.set()
    leader.join(5)
    follower.join(5)
    assert not leader.is_alive() and not follower.is_alive()
    assert len(computations) == 1
    assert flight.done.is_set()
    assert index._inflight == {}
    if failure is MemoryError:
        assert results == [{"total": 4}, {"total": 4}]
        assert errors == []
    else:
        assert results == []
        assert len(errors) == 2 and all(isinstance(exc, RuntimeError) for exc in errors)

    # Failed publication must not poison the next caller's query key.
    monkeypatch.setattr(index, "_responses", OrderedDict())
    assert index.query("reports", {}, {}, 1, 10) == {"total": 4}
    assert len(computations) == 2
    assert index.query("reports", {}, {}, 1, 10) == {"total": 4}
    assert len(computations) == 2


def test_url_pagination_defaults_share_the_same_cached_answer(monkeypatch: pytest.MonkeyPatch):
    index = QueryIndex([])
    computations: list[tuple[int, int]] = []

    def compute(view, filters, reviews, page, limit, report_id):
        computations.append((page, limit))
        return {"page": page, "limit": limit}

    monkeypatch.setattr(index, "_query", compute)
    first = index.query("reports", {"period": "all"}, {}, 1, 10)
    explicit = index.query("reports", {"period": "all", "page": "1", "limit": "10"}, {}, 1, 10)
    assert first == explicit
    assert computations == [(1, 10)]
    assert index.query("reports", {"period": "all", "page": "2"}, {}, 2, 10)["page"] == 2
    assert computations == [(1, 10), (2, 10)]
    index.query("reports", {"period": "all", "verdict": "malicious"}, {}, 1, 10)
    assert computations == [(1, 10), (2, 10), (1, 10)]

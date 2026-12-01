"""One poll pass over the npm stream with triage: what is queued, what is recorded.

Nothing here reaches a registry: ``read_feed`` and ``read_metadata`` are replaced.
"""

from __future__ import annotations

import gzip
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from hyena_collector import NPM_ABBREVIATED, CollectorSafetyError
from hyena_worker import registry_adapter
from hyena_worker.passed_over import PassedOverLog

NOW = datetime.now(UTC)


def _stamp(hours_ago: float) -> str:
    return (NOW - timedelta(hours=hours_ago)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _packument(name: str, versions: dict[str, float]) -> dict[str, Any]:
    latest = max(versions, key=lambda version: -versions[version])
    return {
        "dist-tags": {"latest": latest},
        "time": {version: _stamp(age) for version, age in versions.items()},
        "versions": {
            version: {
                "dist": {"tarball": f"https://registry.npmjs.org/{name}/-/{name}-{version}.tgz"}
            }
            for version in versions
        },
    }


PACKAGES = {
    # Three versions in a day: the shape a throwaway or hijacked package has.
    "xbails-like": {"0.0.5": 5.0, "0.0.6": 3.0, "0.0.7": 1.0},
    "big-library": {f"1.{index}.0": 500.0 - index for index in range(40)},
    "@mono/one": {f"2.{index}.0": 300.0 - index for index in range(10)},
    "@mono/two": {f"2.{index}.0": 300.0 - index for index in range(10)},
}


def _read_feed(url: str) -> bytes:
    if "replicate.npmjs.com" in url:
        rows: list[dict[str, object]] = [
            {"seq": 500 + index, "id": name} for index, name in enumerate(PACKAGES)
        ]
        rows.append({"seq": 600, "id": "taken-down", "deleted": True})
        return json.dumps({"results": rows, "last_seq": 600}).encode("utf-8")
    return b"<rss><channel></channel></rss>"


def _read_metadata(url: str, *, accept: str = "application/json") -> dict[str, Any]:
    name = url.split("registry.npmjs.org/", 1)[1]
    document = _packument(name, PACKAGES[name])
    if accept == NPM_ABBREVIATED:
        return {"dist-tags": document["dist-tags"], "versions": document["versions"]}
    return document


@pytest.fixture
def source(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> registry_adapter.RegistryDiscoverySource:
    monkeypatch.setattr(registry_adapter, "read_feed", _read_feed)
    monkeypatch.setattr(registry_adapter, "read_metadata", _read_metadata)
    return registry_adapter.RegistryDiscoverySource(
        npm_limit=2,
        pypi_limit=0,
        checkpoints=registry_adapter.MemoryCheckpointStore(positions={"npm": "499"}),
        passed_over_log=PassedOverLog(tmp_path / "passed-over"),
        trusted_priority=None,
        npm_established_reserve=1,
    )


def test_a_pass_queues_by_shape_and_records_the_rest(
    source: registry_adapter.RegistryDiscoverySource, tmp_path: Path
) -> None:
    found = list(source.poll())

    # The few-version package first, with one more version it published in the last
    # day, then the established packages in feed order while the budget lasts.
    assert [target.idempotency_key for target in found] == [
        "fetch:npm:xbails-like:0.0.7",
        "fetch:npm:xbails-like:0.0.6",
        "fetch:npm:big-library:1.39.0",
    ]

    # The whole window is accounted for, so the next pass starts after it.
    assert source.checkpoints.read("npm") == "600"
    logged = []
    for path in (tmp_path / "passed-over").glob("*.jsonl.gz"):
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            logged.extend(json.loads(line) for line in handle)
    assert {entry["name"]: entry["reason"] for entry in logged} == {
        "taken-down": "deleted",
        "@mono/one": "over_budget:established",
        "@mono/two": "scope_burst",
    }
    assert source.npm_ledger["triage"] == {
        "selected:few_versions": 1,
        "selected:established": 1,
        "passed:over_budget:established": 1,
        "passed:scope_burst": 1,
    }


def test_the_extra_versions_stay_within_a_fifth_of_the_budget(
    source: registry_adapter.RegistryDiscoverySource,
) -> None:
    found = list(source.poll())

    extras = [target for target in found if target.name == "xbails-like"][1:]
    # npm_limit 2 -> at least one extra, never more than max(1, 2 // 5).
    assert len(extras) == 1
    assert extras[0].version == "0.0.6"


def test_the_old_feed_order_pick_is_still_there_when_triage_is_off(
    source: registry_adapter.RegistryDiscoverySource,
) -> None:
    source.npm_triage = False

    found = list(source.poll())

    assert [target.name for target in found] == ["xbails-like", "big-library"]
    # Resumed from the last row taken, not the end of the window.
    assert source.checkpoints.read("npm") == "501"


def test_a_picked_name_that_no_longer_resolves_is_recorded(
    source: registry_adapter.RegistryDiscoverySource,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """The abbreviated document can outlive the full one during a takedown."""

    def metadata(url: str, *, accept: str = "application/json") -> dict[str, Any]:
        if url.endswith("/xbails-like") and accept != NPM_ABBREVIATED:
            raise CollectorSafetyError("registry metadata returned status 404")
        return _read_metadata(url, accept=accept)

    monkeypatch.setattr(registry_adapter, "read_metadata", metadata)

    found = list(source.poll())

    assert "xbails-like" not in {target.name for target in found}
    logged = []
    for path in (tmp_path / "passed-over").glob("*.jsonl.gz"):
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            logged.extend(json.loads(line) for line in handle)
    assert {"name": "xbails-like", "reason": "unresolved"}.items() <= next(
        entry for entry in logged if entry["name"] == "xbails-like"
    ).items()

"""Synthetic fixtures for the read-only OpenSSF MAL metadata provider."""

from __future__ import annotations

import json
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

import pytest
from hyena_dashboard_api import mal_registry

SEEDS = (
    ("MAL-2026-11001", "npm", "fixture-npm-one"),
    ("MAL-2026-11002", "npm", "fixture-npm-two", "smiling-hyena"),
    ("MAL-2026-11003", "npm", "fixture-npm-three", "smile-hyena"),
    ("MAL-2026-11004", "pypi", "fixture-pypi-one", "smiling-hyena"),
)
REPORT_ID = "f6466201-aa5b-4136-b458-f88e7b9b4575"


@pytest.fixture(autouse=True)
def _synthetic_default_sources(monkeypatch):
    """The shipped default list is empty; these tests read a synthetic one."""

    monkeypatch.setattr(
        mal_registry,
        "_SEEDS",
        tuple({"id": row[0], "ecosystem": row[1], "name": row[2]} for row in SEEDS),
    )


def _document(record_id: str, ecosystem: str, name: str, credit_name: str) -> dict:
    return {
        "id": record_id,
        "published": "2026-09-01T00:00:00Z",
        "modified": "2026-09-02T00:00:00Z",
        "summary": "secret narrative summary should not be returned",
        "details": "secret report body should not be returned",
        "affected": [
            {"package": {"ecosystem": ecosystem, "name": name}, "versions": ["1.0", "2.0"]}
        ],
        "credits": [
            {"name": credit_name, "type": "FINDER"},
            {"name": "Synthetic Joint Finder", "type": "FINDER"},
        ],
        "references": [
            {
                "type": "EVIDENCE",
                "url": f"https://dashboard.example.org/#/report/{REPORT_ID}?tab=summary",
            },
            {"type": "EVIDENCE", "url": f"https://evil.example/#/report/{REPORT_ID}"},
            {"type": "WEB", "url": f"https://example.test/#/report/{REPORT_ID}"},
        ],
    }


def _write(directory: Path, seed: tuple[str, str, str, str]) -> None:
    record_id, ecosystem, name, credit = seed
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"{record_id}.json").write_text(
        json.dumps(_document(record_id, ecosystem, name, credit)), encoding="utf-8"
    )


def _clear_cache() -> None:
    with mal_registry._CONDITION:
        mal_registry._CACHE.clear()
        mal_registry._LOADING.clear()


def test_offline_provider_returns_only_verified_metadata_and_trusted_report_ids(
    tmp_path: Path, monkeypatch
):
    for seed in SEEDS:
        _write(tmp_path, seed)
    monkeypatch.setenv("HYENA_DASHBOARD_MAL_RECORDS_DIR", str(tmp_path))
    _clear_cache()


def test_source_file_replaces_defaults_and_content_fingerprint_invalidates_cache(
    tmp_path: Path, monkeypatch
):
    records_dir = tmp_path / "records"
    first = ("MAL-2026-17777", "npm", "safe-fixture-one", "smiling-hyena")
    second = ("MAL-2026-17778", "pypi", "safe-fixture-two", "smiling-hyena")
    _write(records_dir, first)
    _write(records_dir, second)
    sources_file = tmp_path / "sources.json"
    sources_file.write_text(json.dumps([{"id": first[0], "ecosystem": first[1], "name": first[2]}]))
    monkeypatch.setenv("HYENA_DASHBOARD_MAL_RECORDS_DIR", str(records_dir))
    monkeypatch.setenv("HYENA_DASHBOARD_MAL_SOURCES_FILE", str(sources_file))
    _clear_cache()

    one = mal_registry.get_team_mal_records()
    sources_file.write_text(
        json.dumps([{"id": second[0], "ecosystem": second[1], "name": second[2]}])
    )
    two = mal_registry.get_team_mal_records()

    assert one["status"] == "available"
    assert [record["id"] for record in one["records"]] == [first[0]]
    assert two["status"] == "available"
    assert [record["id"] for record in two["records"]] == [second[0]]
    _clear_cache()


def test_invalid_source_file_is_unavailable_without_default_fallback(tmp_path: Path, monkeypatch):
    sources_file = tmp_path / "invalid-sources.json"
    sources_file.write_text(
        json.dumps([{"id": "MAL-2026-11111", "ecosystem": "npm", "name": "../x"}])
    )
    monkeypatch.setenv("HYENA_DASHBOARD_MAL_SOURCES_FILE", str(sources_file))
    monkeypatch.delenv("HYENA_DASHBOARD_MAL_RECORDS_DIR", raising=False)
    _clear_cache()

    result = mal_registry.get_team_mal_records()

    assert result["status"] == "unavailable"
    assert result["records"] == []
    _clear_cache()


def test_overlong_versions_are_dropped_without_altering_version_identity():
    seed = SEEDS[0]
    document = _document(*seed)
    document["affected"][0]["versions"] = ["x" * 257, "1.2.3"]

    record = mal_registry._adapt(document, {"id": seed[0], "ecosystem": seed[1], "name": seed[2]})

    assert record is not None
    assert record["versions"] == ["1.2.3"]


def test_result_budget_trims_version_lists_and_marks_partial():
    records = [
        {"id": f"MAL-2026-{index:05d}", "versions": ["v" * 256] * 2_000} for index in range(32)
    ]

    result = mal_registry._result(records, 32, 32, "2026-09-27T00:00:00+00:00")

    assert result["status"] == "partial"
    assert len(json.dumps(result).encode()) <= 1024 * 1024


def test_loader_exception_releases_singleflight_and_serves_stale_value(tmp_path: Path, monkeypatch):
    for seed in SEEDS:
        _write(tmp_path, seed)
    monkeypatch.setenv("HYENA_DASHBOARD_MAL_RECORDS_DIR", str(tmp_path))
    _clear_cache()
    previous = mal_registry.get_team_mal_records()
    cache_key = f"offline:{tmp_path.resolve()}:default"
    with mal_registry._CONDITION:
        mal_registry._CACHE[cache_key] = (0, previous)
    with patch.object(mal_registry, "_load", side_effect=RuntimeError("synthetic load failure")):
        result = mal_registry.get_team_mal_records()
        followup = mal_registry.get_team_mal_records()

    assert result["stale"] is True
    assert result["records"] == previous["records"]
    assert followup == result
    assert cache_key not in mal_registry._LOADING
    _clear_cache()

    result = mal_registry.get_team_mal_records()

    assert result["status"] == "available"
    assert result["checked_at"]
    assert len(result["records"]) == 4
    row = next(record for record in result["records"] if record["id"] == "MAL-2026-11004")
    assert row == {
        "id": "MAL-2026-11004",
        "ecosystem": "pypi",
        "name": "fixture-pypi-one",
        "versions": ["1.0", "2.0"],
        "published_at": "2026-09-01T00:00:00Z",
        "modified_at": "2026-09-02T00:00:00Z",
        "url": "https://github.com/ossf/malicious-packages/blob/main/osv/malicious/pypi/fixture-pypi-one/MAL-2026-11004.json",
        "report_ids": [REPORT_ID],
        "withdrawn": False,
    }
    output = json.dumps(result)
    assert "secret narrative" not in output
    assert "secret report body" not in output
    assert "Synthetic Joint Finder" not in output
    assert len(output.encode()) < 1024 * 1024
    _clear_cache()


def test_offline_missing_invalid_or_uncredited_records_are_not_reported_as_zero(
    tmp_path: Path, monkeypatch
):
    _write(tmp_path, SEEDS[0])
    bad = _document(*SEEDS[1])
    bad["credits"] = [{"name": "other", "type": "FINDER"}]
    (tmp_path / f"{SEEDS[1][0]}.json").write_text(json.dumps(bad), encoding="utf-8")
    (tmp_path / f"{SEEDS[2][0]}.json").write_text("not json", encoding="utf-8")
    (tmp_path / f"{SEEDS[3][0]}.json").symlink_to(tmp_path / f"{SEEDS[0][0]}.json")
    monkeypatch.setenv("HYENA_DASHBOARD_MAL_RECORDS_DIR", str(tmp_path))
    _clear_cache()

    result = mal_registry.get_team_mal_records()

    assert result["status"] == "partial"
    assert [record["id"] for record in result["records"]] == [SEEDS[0][0]]
    _clear_cache()


def test_remote_fetch_uses_only_official_raw_urls_and_caches_success(monkeypatch):
    monkeypatch.delenv("HYENA_DASHBOARD_MAL_RECORDS_DIR", raising=False)
    requested = []

    def fake_urlopen(request, timeout):
        requested.append((request.full_url, timeout))
        seed = next(seed for seed in SEEDS if seed[0] in request.full_url)
        return BytesIO(json.dumps(_document(*seed)).encode())

    _clear_cache()
    with patch.object(mal_registry, "urlopen", side_effect=fake_urlopen):
        first = mal_registry.get_team_mal_records()
        second = mal_registry.get_team_mal_records()

    assert first["status"] == "available"
    assert second == first
    assert len(requested) == 4
    assert all(
        url.startswith(
            "https://raw.githubusercontent.com/ossf/malicious-packages/main/osv/malicious/"
        )
        for url, _ in requested
    )
    assert {timeout for _, timeout in requested} == {5}
    _clear_cache()


def test_failed_refresh_preserves_last_verified_value_as_explicitly_stale(
    tmp_path: Path, monkeypatch
):
    for seed in SEEDS:
        _write(tmp_path, seed)
    monkeypatch.setenv("HYENA_DASHBOARD_MAL_RECORDS_DIR", str(tmp_path))
    _clear_cache()
    previous = mal_registry.get_team_mal_records()
    cache_key = f"offline:{tmp_path.resolve()}:default"
    with mal_registry._CONDITION:
        mal_registry._CACHE[cache_key] = (0, previous)
    for seed in SEEDS:
        (tmp_path / f"{seed[0]}.json").write_text("{}", encoding="utf-8")

    result = mal_registry.get_team_mal_records()

    assert result["status"] == "partial"
    assert result["stale"] is True
    assert result["records"] == previous["records"]
    _clear_cache()

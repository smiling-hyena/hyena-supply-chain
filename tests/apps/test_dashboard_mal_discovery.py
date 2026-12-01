"""MAL ids found through OSV for packages people confirmed malicious (synthetic, no network)."""

from __future__ import annotations

import json
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

import pytest
from hyena_dashboard_api import mal_registry

from tests.apps.test_dashboard_mal_registry import (  # noqa: F401
    _clear_cache,
    _document,
    _synthetic_default_sources,
)


def _reset() -> None:
    _clear_cache()
    with mal_registry._DISCOVERY_LOCK:
        mal_registry._DISCOVERED.clear()
        mal_registry._KEPT.clear()
        mal_registry._KEPT_STATE["loaded"] = False


@pytest.fixture(autouse=True)
def _fresh_state(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("HYENA_DASHBOARD_MAL_SOURCES_FILE", raising=False)
    monkeypatch.delenv("HYENA_DASHBOARD_MAL_RECORDS_DIR", raising=False)
    monkeypatch.delenv(mal_registry._DISCOVERY_ENV, raising=False)
    monkeypatch.delenv(mal_registry._DISCOVERED_FILE_ENV, raising=False)
    _reset()
    yield
    _reset()


def _osv(answers: dict[str, list[str] | None], recorded: dict[str, str] | None = None):
    """A fake urlopen: OSV answers by package name; None makes that query fail.

    ``recorded`` maps an asked name to the name the OSV record carries.
    """

    asked: list[str] = []

    def fake(request, timeout):
        body = json.loads(request.data)
        name = body["package"]["name"]
        asked.append(f"{body['package']['ecosystem']}/{name}")
        ids = answers.get(name, [])
        if ids is None:
            raise OSError("osv down")
        ecosystem = body["package"]["ecosystem"]
        package = {"ecosystem": ecosystem, "name": (recorded or {}).get(name, name)}
        vulns = [{"id": value, "affected": [{"package": package}]} for value in ids]
        return BytesIO(json.dumps({"vulns": vulns}).encode())

    return fake, asked


def test_discovery_is_off_unless_asked_for() -> None:
    with patch.object(mal_registry, "urlopen") as opened:
        mal_registry.discover([("npm", "left-pad")])

    opened.assert_not_called()
    assert mal_registry._discovered_sources() == ()


def test_confirmed_packages_are_asked_and_only_mal_ids_kept(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(mal_registry._DISCOVERY_ENV, "osv")
    fake, asked = _osv({"evil-pkg": ["MAL-2026-12345", "GHSA-xxxx-yyyy-zzzz"], "Evil_Py": []})

    with patch.object(mal_registry, "urlopen", side_effect=fake):
        mal_registry.discover(
            [("npm", "evil-pkg"), ("npm", "evil-pkg"), ("pypi", "Evil_Py"), ("cargo", "x")]
        )

    assert sorted(asked) == ["PyPI/Evil_Py", "npm/evil-pkg"]
    assert mal_registry._discovered_sources() == (
        {"id": "MAL-2026-12345", "ecosystem": "npm", "name": "evil-pkg"},
    )


def test_names_that_are_not_package_names_are_never_sent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(mal_registry._DISCOVERY_ENV, "osv")
    fake, asked = _osv({})

    with patch.object(mal_registry, "urlopen", side_effect=fake):
        mal_registry.discover([("npm", "../etc/passwd"), ("npm", None), ("pypi", "a b"), "bad"])

    assert asked == []


def test_an_answer_is_kept_for_twelve_hours_and_a_failure_keeps_the_last_ids(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(mal_registry._DISCOVERY_ENV, "osv")
    clock = [1000.0]
    monkeypatch.setattr(mal_registry, "monotonic", lambda: clock[0])
    fake, asked = _osv({"evil-pkg": ["MAL-2026-12345"]})
    with patch.object(mal_registry, "urlopen", side_effect=fake):
        mal_registry.discover([("npm", "evil-pkg")])
        clock[0] += 60
        mal_registry.discover([("npm", "evil-pkg")])
    assert asked == ["npm/evil-pkg"]

    clock[0] += mal_registry._DISCOVERY_SECONDS
    down, asked_again = _osv({"evil-pkg": None})
    with patch.object(mal_registry, "urlopen", side_effect=down):
        mal_registry.discover([("npm", "evil-pkg")])
        clock[0] += 60
        mal_registry.discover([("npm", "evil-pkg")])

    assert asked_again == ["npm/evil-pkg"]
    assert [seed["id"] for seed in mal_registry._discovered_sources()] == ["MAL-2026-12345"]


def test_one_refresh_asks_a_bounded_number_of_packages(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(mal_registry._DISCOVERY_ENV, "osv")
    fake, asked = _osv({})
    names = [
        ("npm", f"pkg-{index:03d}") for index in range(mal_registry._DISCOVERY_PER_REFRESH + 7)
    ]

    with patch.object(mal_registry, "urlopen", side_effect=fake):
        mal_registry.discover(names)

    assert len(asked) == mal_registry._DISCOVERY_PER_REFRESH


def test_discovered_ids_join_the_list_and_still_need_the_team_as_finder(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv(mal_registry._DISCOVERY_ENV, "osv")
    records = tmp_path / "records"
    records.mkdir()
    for record_id, name, finder in (
        ("MAL-2026-20001", "ours-pkg", "smiling-hyena"),
        ("MAL-2026-20002", "theirs-pkg", "amazon-inspector"),
    ):
        (records / f"{record_id}.json").write_text(
            json.dumps(_document(record_id, "npm", name, finder)), encoding="utf-8"
        )
    monkeypatch.setenv("HYENA_DASHBOARD_MAL_RECORDS_DIR", str(records))
    fake, _ = _osv({"ours-pkg": ["MAL-2026-20001"], "theirs-pkg": ["MAL-2026-20002"]})
    with patch.object(mal_registry, "urlopen", side_effect=fake):
        mal_registry.discover([("npm", "ours-pkg"), ("npm", "theirs-pkg")])

    result = mal_registry.get_team_mal_records()

    ids = [record["id"] for record in result["records"]]
    assert "MAL-2026-20001" in ids
    assert "MAL-2026-20002" not in ids


def test_without_discovery_the_list_is_the_operator_list() -> None:
    assert mal_registry._operator_sources()[0] == mal_registry._SEEDS
    assert mal_registry._discovered_sources() == ()


def test_the_name_the_record_carries_is_used_to_read_it(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(mal_registry._DISCOVERY_ENV, "osv")
    fake, _ = _osv({"Evil_Py": ["MAL-2026-30001"]}, recorded={"Evil_Py": "evil-py"})

    with patch.object(mal_registry, "urlopen", side_effect=fake):
        mal_registry.discover([("pypi", "Evil_Py")])

    assert mal_registry._discovered_sources() == (
        {"id": "MAL-2026-30001", "ecosystem": "pypi", "name": "evil-py"},
    )


def test_found_ids_survive_a_restart_and_pruned_reports(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    kept = tmp_path / "mal-discovered.json"
    monkeypatch.setenv(mal_registry._DISCOVERY_ENV, "osv")
    monkeypatch.setenv(mal_registry._DISCOVERED_FILE_ENV, str(kept))
    fake, _ = _osv({"evil-pkg": ["MAL-2026-12345"]})
    with patch.object(mal_registry, "urlopen", side_effect=fake):
        mal_registry.discover([("npm", "evil-pkg")])
    assert json.loads(kept.read_text(encoding="utf-8")) == [
        {"id": "MAL-2026-12345", "ecosystem": "npm", "name": "evil-pkg"}
    ]

    _reset()  # a restart; the package is no longer among the candidates
    with patch.object(mal_registry, "urlopen") as opened:
        mal_registry.discover([])

    opened.assert_not_called()
    assert mal_registry._discovered_sources() == (
        {"id": "MAL-2026-12345", "ecosystem": "npm", "name": "evil-pkg"},
    )


def test_a_kept_file_with_bad_rows_is_read_only_for_its_good_rows(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    kept = tmp_path / "mal-discovered.json"
    kept.write_text(
        json.dumps(
            [
                {"id": "MAL-2026-12345", "ecosystem": "npm", "name": "evil-pkg"},
                {"id": "GHSA-1", "ecosystem": "npm", "name": "x-pkg"},
                {"id": "MAL-2026-12346", "ecosystem": "cargo", "name": "y-pkg"},
                {"id": "MAL-2026-12347", "ecosystem": "npm", "name": "../z"},
                "junk",
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv(mal_registry._DISCOVERY_ENV, "osv")
    monkeypatch.setenv(mal_registry._DISCOVERED_FILE_ENV, str(kept))

    assert mal_registry._discovered_sources() == (
        {"id": "MAL-2026-12345", "ecosystem": "npm", "name": "evil-pkg"},
    )


def _records_dir(tmp_path: Path, rows: list[tuple[str, str, str]]) -> Path:
    records = tmp_path / "records"
    records.mkdir()
    for record_id, name, finder in rows:
        (records / f"{record_id}.json").write_text(
            json.dumps(_document(record_id, "npm", name, finder)), encoding="utf-8"
        )
    return records


def test_a_discovered_id_of_another_finder_is_a_check_not_a_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Most ids OSV names belong to other finders; the list must stay "available" and be
    cached for the full day, not marked partial and fetched again every five minutes."""

    monkeypatch.setenv(mal_registry._DISCOVERY_ENV, "osv")
    records = _records_dir(
        tmp_path,
        [
            ("MAL-2026-11001", "fixture-npm-one", "smiling-hyena"),
            ("MAL-2026-11002", "fixture-npm-two", "smiling-hyena"),
            ("MAL-2026-11003", "fixture-npm-three", "smiling-hyena"),
            ("MAL-2026-11004", "fixture-pypi-one", "smiling-hyena"),
            ("MAL-2026-20002", "theirs-pkg", "amazon-inspector"),
        ],
    )
    (records / "MAL-2026-11004.json").write_text(
        json.dumps(_document("MAL-2026-11004", "pypi", "fixture-pypi-one", "smiling-hyena")),
        encoding="utf-8",
    )
    monkeypatch.setenv("HYENA_DASHBOARD_MAL_RECORDS_DIR", str(records))
    fake, _ = _osv({"theirs-pkg": ["MAL-2026-20002"]})
    with patch.object(mal_registry, "urlopen", side_effect=fake):
        mal_registry.discover([("npm", "theirs-pkg")])

    result = mal_registry.get_team_mal_records()

    assert result["status"] == "available"
    assert "MAL-2026-20002" not in [record["id"] for record in result["records"]]
    ((expires, _),) = mal_registry._CACHE.values()
    assert expires - mal_registry.monotonic() > mal_registry._FAILURE_CACHE_SECONDS


def test_a_discovered_id_that_cannot_be_read_is_still_a_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv(mal_registry._DISCOVERY_ENV, "osv")
    records = _records_dir(tmp_path, [])
    monkeypatch.setenv("HYENA_DASHBOARD_MAL_RECORDS_DIR", str(records))
    fake, _ = _osv({"gone-pkg": ["MAL-2026-20003"]})
    with patch.object(mal_registry, "urlopen", side_effect=fake):
        mal_registry.discover([("npm", "gone-pkg")])

    assert mal_registry.get_team_mal_records()["status"] != "available"

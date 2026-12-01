"""Dashboard tests use local MAL fixtures unless a test explicitly mocks remote reads."""

import pytest


@pytest.fixture(autouse=True)
def offline_mal_records(monkeypatch: pytest.MonkeyPatch, tmp_path):
    directory = tmp_path / "empty-mal-records"
    directory.mkdir()
    monkeypatch.setenv("HYENA_DASHBOARD_MAL_RECORDS_DIR", str(directory))
    monkeypatch.delenv("HYENA_DASHBOARD_MAL_SOURCES_FILE", raising=False)

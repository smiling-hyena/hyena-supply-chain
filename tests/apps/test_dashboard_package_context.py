import unittest
from io import BytesIO
from unittest.mock import patch

from hyena_dashboard_api.registry import package_context


class RegistryContextTests(unittest.TestCase):
    def npm(self, publisher="alice", earlier: str | None = "alice", extra=None):
        package = {
            "versions": {
                "1.0": {"_npmUser": {"name": earlier}},
                "1.1": {"_npmUser": {"name": publisher}, "author": {"name": "Author"}},
            },
            "time": {"1.0": "2026-01-01T00:00:00Z", "1.1": "2026-01-11T00:00:00Z"},
            "maintainers": [{"name": "current-owner"}],
        }
        if extra:
            package.update(extra)
        with patch(
            "hyena_dashboard_api.registry._json",
            side_effect=[package, {"downloads": 0, "start": "2026-01-01", "end": "2026-01-07"}],
        ):
            return package_context("npm", "@team/example", "1.1")

    def test_publisher_and_chronological_release_gaps(self):
        result = self.npm()
        self.assertEqual(result["publisher_status"], "existing")
        self.assertEqual(result["author"], "Author")
        self.assertEqual(result["maintainers"], ["current-owner"])
        self.assertEqual(result["releases"][0]["gap_days"], 10)
        self.assertEqual(result["downloads"]["count"], 0)
        self.assertEqual(self.npm("bob")["publisher_status"], "new")
        self.assertEqual(self.npm("bob", None)["publisher_status"], "unknown")

    def test_first_release_does_not_claim_known_history(self):
        self.assertEqual(
            self.npm(extra={"time": {"1.1": "2026-01-11T00:00:00Z"}})["publisher_status"], "unknown"
        )

    def test_pypi_uses_first_upload_and_requested_version_author(self):
        package = {
            "info": {"version": "2", "author": "New Author"},
            "releases": {
                "1": [
                    {"upload_time_iso_8601": "2026-02-02T00:00:00Z"},
                    {"upload_time_iso_8601": "2026-02-01T00:00:00Z"},
                ],
                "2": [],
            },
        }
        with patch(
            "hyena_dashboard_api.registry._json",
            side_effect=[
                package,
                {"info": {"author": "Original Author"}},
                {"data": {"last_week": 42}},
            ],
        ):
            result = package_context("pypi", "example", "1")
        self.assertEqual(result["author"], "Original Author")
        self.assertEqual(result["publisher_status"], "unknown")
        self.assertEqual(result["releases"][0]["published_at"], "2026-02-01T00:00:00+00:00")
        self.assertEqual(result["downloads"]["count"], 42)
        self.assertIsNone(result["downloads"]["start"])

    def test_cache_preserves_fetch_time_and_does_not_repeat_requests(self):
        from hyena_dashboard_api import registry

        registry._CACHE.clear()
        with patch.object(registry, "urlopen", return_value=BytesIO(b'{"downloads": 0}')) as fetch:
            first = registry._json("https://api.npmjs.org/test")
            second = registry._json("https://api.npmjs.org/test")
        self.assertEqual(fetch.call_count, 1)
        self.assertIs(first, second)
        assert second is not None
        self.assertIn("_hyena_fetched_at", second)
        registry._CACHE.clear()

    def test_outage_and_invalid_package_are_unknown_not_zero(self):
        with patch("hyena_dashboard_api.registry._json", return_value=None) as fetch:
            result = package_context("npm", "example", "1")
            self.assertIsNone(result["downloads"])
            self.assertEqual(result["status"], "unavailable")
            fetch.reset_mock()
            package_context("npm", "../../private", "1")
            fetch.assert_not_called()

    def test_returning_publisher_is_compared_with_all_earlier_releases(self):
        package = {
            "versions": {
                v: {"_npmUser": {"name": n}}
                for v, n in [("1", "Alice"), ("2", "bob"), ("3", "alice"), ("4", "future")]
            },
            "time": {str(n): f"2026-01-0{n}T00:00:00Z" for n in range(1, 5)},
        }
        with patch("hyena_dashboard_api.registry._json", side_effect=[package, None]):
            result = package_context("npm", "example", "3")
        self.assertEqual(result["publisher_status"], "existing")
        self.assertEqual(result["compared_version_count"], 2)
        package["versions"]["3"]["_npmUser"]["name"] = "future"
        with patch("hyena_dashboard_api.registry._json", side_effect=[package, None]):
            self.assertEqual(package_context("npm", "example", "3")["publisher_status"], "new")

    def test_complete_first_release_and_incomplete_deleted_history(self):
        package = {
            "versions": {"1": {"_npmUser": {"name": "alice"}}},
            "time": {"1": "2026-01-02T00:00:00Z"},
        }
        with patch("hyena_dashboard_api.registry._json", side_effect=[package, None]):
            self.assertEqual(
                package_context("npm", "example", "1")["publisher_status"], "first_release"
            )
        package["time"]["0"] = "2026-01-01T00:00:00Z"
        with patch("hyena_dashboard_api.registry._json", side_effect=[package, None]):
            self.assertEqual(package_context("npm", "example", "1")["publisher_status"], "unknown")

    def test_pypi_normalization_and_real_roles_are_separate_from_declarations(self):
        package = {
            "info": {"version": "1", "author": "Author", "maintainer": "Declared"},
            "ownership": {"roles": [{"role": "Owner", "user": "owner"}]},
            "releases": {"1": None},
        }
        with patch(
            "hyena_dashboard_api.registry._json", side_effect=[package, {"data": None}]
        ) as fetch:
            result = package_context("pypi", "My_Package.Name", "1")
        self.assertIn("my-package-name", fetch.call_args_list[0].args[0])
        self.assertEqual(result["maintainers"], ["owner"])
        self.assertEqual(result["declared_maintainer"], "Declared")
        self.assertEqual(result["releases"], [])
        self.assertIsNone(result["downloads"])


if __name__ == "__main__":
    unittest.main()


def test_context_routes_read_the_selected_report_and_follow_visitor_permissions(
    tmp_path, monkeypatch
):
    import json

    import pytest
    from fastapi import HTTPException
    from hyena_dashboard_api import app as dashboard
    from hyena_dashboard_api.admin import visitor_may

    from tests.apps.test_dashboard_api import _endpoint, _write_report

    monkeypatch.setenv("HYENA_REPORTS_DIR", str(tmp_path))
    monkeypatch.setenv("HYENA_DASHBOARD_ALLOW_ANONYMOUS", "1")
    _write_report(tmp_path, "report.json")
    report = json.loads((tmp_path / "report.json").read_text())
    app = dashboard.create_app()
    context = _endpoint(app, "/api/reports/{report_id}/package-context")
    with patch.object(
        dashboard, "package_context", return_value={"status": "unavailable"}
    ) as fetch:
        assert context(report["report_id"]) == {"status": "unavailable"}
        fetch.assert_called_once_with("npm", "safe", "1.0.0")
        with pytest.raises(HTTPException) as missing:
            context("missing")
        assert missing.value.status_code == 404
    rule = _endpoint(app, "/api/reports/{report_id}/sast-rules/{signal_id}")
    signal_id = report["sast_signals"]["signals"][0]["signal_id"]
    assert rule(report["report_id"], signal_id)["status"] == "unavailable"
    with pytest.raises(HTTPException) as missing_signal:
        rule(report["report_id"], "missing")
    assert missing_signal.value.status_code == 404
    for suffix in ("package-context", f"sast-rules/{signal_id}"):
        path = f"/api/reports/{report['report_id']}/{suffix}"
        assert visitor_may("GET", path)
        assert not visitor_may("POST", path)
    assert not visitor_may("GET", f"/api/reports/{report['report_id']}/review")

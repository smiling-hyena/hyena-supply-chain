"""The score view does not depend on the large evidence display builder."""

import gzip
import json
from unittest.mock import patch

from hyena_dashboard_api.priority_view import PriorityView, project


def test_priority_projection_stops_before_evidence(tmp_path):
    path = tmp_path / "report.json"
    artifact = {
        "package": {"name": "fixture", "version": "1.0.0", "ecosystem": "npm"},
        "metadata_risk_score": 0,
        "priority_reasons": [],
        "metadata": {
            "collector_priority_details": {"schema_version": 1, "items": []},
            "unrelated": "x" * 10000,
        },
    }
    # Deliberately unfinished tail: projection must stop before reading it.
    path.write_text('{"artifact":' + json.dumps(artifact) + ',"sast_signals":[' + " " * 100000)
    result = json.loads(project(path))
    assert result["artifact"]["metadata_risk_score"] == 0
    assert set(result) == {"artifact"}
    assert set(result["artifact"]["metadata"]) == {"collector_priority_details"}


def test_priority_gzip_cache_and_file_replacement(tmp_path):
    path = tmp_path / "report.json.gz"

    def write(score):
        with gzip.open(path, "wt") as stream:
            json.dump({"artifact": {"metadata_risk_score": score, "priority_reasons": []}}, stream)

    def stamp():
        stat = path.stat()
        return stat.st_size, stat.st_mtime_ns

    write(1)
    view = PriorityView()
    first_stamp = stamp()
    first = view.read(path, first_stamp)
    with patch("hyena_dashboard_api.priority_view.project", side_effect=AssertionError("reread")):
        assert view.read(path, first_stamp) == first
    write(20)
    assert json.loads(view.read(path, stamp()))["artifact"]["metadata_risk_score"] == 20
    try:
        view.read(path, first_stamp)
    except OSError:
        pass
    else:
        raise AssertionError("stale report stamp accepted")


def test_priority_rejects_oversized_attachment(tmp_path):
    path = tmp_path / "report.json"
    path.write_text(
        json.dumps(
            {
                "artifact": {
                    "metadata": {"collector_priority_details": {"items": [{"after": "x" * 300000}]}}
                }
            }
        )
    )
    try:
        project(path)
    except ValueError:
        pass
    else:
        raise AssertionError("unbounded attachment accepted")

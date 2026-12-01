"""Display attachments follow the scoring comparisons without changing their result."""

from datetime import UTC, datetime

from hyena_collector.priority import assess_npm

NOW = datetime(2026, 10, 8, tzinfo=UTC)


def release(publisher="alice", scripts=None, dependencies=None):
    return {
        "_npmUser": {"name": publisher},
        "maintainers": [{"name": publisher}],
        "scripts": scripts or {},
        "dependencies": dependencies or {},
        "repository": "https://example.invalid/project",
        "readme": "Fixture",
        "license": "MIT",
        "description": "Fixture",
    }


def score(current, previous=None):
    document = {
        "versions": {"1.0.0": previous or release(), "1.1.0": current},
        "time": {"1.0.0": "2026-01-01T00:00:00Z", "1.1.0": "2026-02-01T00:00:00Z"},
    }
    return assess_npm(document, "1.1.0", package_name="fixture-pkg", now=NOW)


def test_records_changed_publisher_hooks_and_named_dependencies():
    result = score(
        release(
            "bob",
            {"postinstall": "node setup.js", "install": "node new.js"},
            {"alpha": "^2", "beta": "^1", "remote": "https://example.invalid/pkg.tgz"},
        ),
        release(scripts={"install": "node old.js"}, dependencies={"alpha": "^1"}),
    )
    snapshot = result.details
    assert snapshot is not None
    assert snapshot["package_version"] == "1.1.0"
    assert snapshot["captured_at"] == NOW.isoformat()
    rows = {(row["rule"], row["name"]): row for row in snapshot["items"]}
    assert rows["publisher_changed", "publisher"]["before"] == "alice"
    assert rows["publisher_changed", "publisher"]["after"] == "bob"
    assert rows["install_hook_added", "postinstall"]["after"] == "node setup.js"
    assert rows["install_command_changed", "install"]["before"] == "node old.js"
    assert rows["dependency_specs_changed", "alpha"]["after"] == "^2"
    assert rows["dependencies_added", "beta"]["before"] is None
    assert rows["external_dependency_added", "remote"]["after"].startswith("https:")
    assert all(row["previous_version"] == "1.0.0" for row in snapshot["items"])
    assert len(snapshot["items"]) == len(rows)  # Same previous/baseline is not duplicated.


def test_retains_burst_baseline_when_previous_version_already_contains_change():
    updated = release("bob", {"postinstall": "node setup.js"}, {"beta": "^1"})
    document = {
        "versions": {"1.0.0": release(), "1.1.0": updated, "1.1.1": updated},
        "time": {
            "1.0.0": "2026-01-01T00:00:00Z",
            "1.1.0": "2026-02-01T00:00:00Z",
            "1.1.1": "2026-02-01T01:00:00Z",
        },
    }
    result = assess_npm(document, "1.1.1", package_name="fixture-pkg", now=NOW)
    assert result.details is not None
    assert all(row["comparison"] == "burst_baseline" for row in result.details["items"])
    assert all(row["previous_version"] == "1.0.0" for row in result.details["items"])
    assert "publisher_changed:+20" in result.reasons


def test_no_history_is_explicitly_an_empty_comparison_not_a_known_absence():
    document = {
        "versions": {"1.0.0": release(scripts={"postinstall": "node setup.js"})},
        "time": {"1.0.0": "2026-01-01T00:00:00Z"},
    }
    result = assess_npm(document, "1.0.0", package_name="fixture-pkg", now=NOW)
    assert result.details is not None
    row = result.details["items"][0]
    assert row["previous_available"] is False
    assert row["previous_version"] is None
    assert not any(row["rule"] == "publisher_changed" for row in result.details["items"])


def test_display_bounds_do_not_change_dependency_scoring():
    result = score(
        release(
            scripts={"postinstall": "x" * 3000}, dependencies={f"pkg-{i}": "^1" for i in range(90)}
        )
    )
    assert result.details is not None
    assert len(result.details["items"]) == 60
    assert result.details["omitted"] == 31
    assert result.details["items"][0]["truncated"] is True
    assert len(result.details["items"][0]["after"]) == 1024
    assert result.score == 33
    assert "dependencies_added:90:+8" in result.reasons


def test_attachment_failure_does_not_erase_a_valid_score():
    import hyena_collector.priority as priority

    original = priority._npm_priority_details

    def fail(*args):
        raise ValueError("fixture attachment failure")

    priority._npm_priority_details = fail
    try:
        result = score(release(scripts={"postinstall": "node setup.js"}))
        assert result.score == 25
        assert result.reasons == ("install_hook_added:postinstall:+25",)
        assert result.details is None
    finally:
        priority._npm_priority_details = original


def test_scored_timeline_and_name_facts_match_the_release():
    document = {
        "versions": {v: release() for v in ("1.0.0", "1.1.0", "11.1.0")},
        "time": {
            "1.0.0": "2026-01-01T00:00:00Z",
            "1.1.0": "2026-01-01T01:00:00Z",
            "11.1.0": "2026-01-01T02:00:00Z",
        },
    }
    result = assess_npm(document, "11.1.0", package_name="recat", now=NOW)
    assert result.details is not None
    rows = result.details["items"]
    assert [r["name"] for r in rows if r["rule"] == "release_burst"] == ["1.0.0", "1.1.0", "11.1.0"]
    jump = next(r for r in rows if r["rule"] == "version_jump")
    assert (jump["before"], jump["after"]) == ("1.1.0", "11.1.0")
    name = next(r for r in rows if r["rule"] == "name_similar_to")
    assert (name["before"], name["after"]) == ("recat", "react")
    assert not any(r["rule"].endswith("missing") for r in rows)


def test_pypi_yanked_facts_use_selected_release_and_optional_reason():
    from hyena_collector.priority import assess_pypi

    document = {
        "info": {"version": "2.0.0"},
        "releases": {
            "1.0.0": [{"filename": "old.whl", "yanked": True, "yanked_reason": "bad build"}],
            "2.0.0": [{"filename": "new.whl", "yanked": False}],
        },
    }
    result = assess_pypi(document, "1.0.0", package_name="synthetic")
    assert result.details is not None
    assert len(result.details["items"]) == 1
    row = result.details["items"][0]
    assert (row["rule"], row["name"], row["after"]) == ("release_yanked", "old.whl", "bad build")
    current = assess_pypi(document, "2.0.0", package_name="synthetic")
    assert current.details is not None
    assert not current.details["items"]

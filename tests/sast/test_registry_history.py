"""The registry-history signal: evidence about a package's history, not its code."""

from __future__ import annotations

from typing import Any

import pytest
from hyena_contracts import REGISTRY_CONTEXT_METADATA_KEY, SignalSeverity, StageOutcome
from hyena_dast.eligibility import select_candidate
from hyena_sast import analyze
from hyena_sast.registry_history import (
    REGISTRY_HISTORY_SIGNAL_TYPE,
    unmet_conditions,
)

from tests.sast.test_analyzer import prepared_for, write_package


def _npm_context(**overrides: Any) -> dict[str, Any]:
    context: dict[str, Any] = {
        "context_version": "hyena-registry-context-v1",
        "ecosystem": "npm",
        "published_at": "2026-09-01T00:00:00+00:00",
        "first_published_at": "2024-01-01T00:00:00+00:00",
        "days_since_first_publish": 974.0,
        "prior_version_count": 12,
        "publisher_seen_before": True,
        "provenance_attested": False,
        "previous_provenance_attested": False,
        "install_script_added": False,
        "maintainer_count": 2,
        "repository_declared": True,
    }
    context.update(overrides)
    return context


def test_an_established_npm_history_meets_every_condition() -> None:
    assert unmet_conditions(_npm_context()) == []


@pytest.mark.parametrize(
    ("override", "reason"),
    [
        ({"prior_version_count": 4}, "fewer_than_5_prior_versions"),
        ({"days_since_first_publish": 179.9}, "first_published_less_than_180_days_before"),
        ({"publisher_seen_before": False}, "publisher_not_seen_on_earlier_versions"),
        ({"publisher_seen_before": None}, "publisher_not_seen_on_earlier_versions"),
        (
            {"previous_provenance_attested": True, "provenance_attested": False},
            "provenance_dropped_since_previous_version",
        ),
        ({"install_script_added": True}, "install_script_added_or_unknown"),
        ({"install_script_added": None}, "install_script_added_or_unknown"),
    ],
)
def test_each_takeover_shape_or_unknown_blocks_it(override: dict[str, Any], reason: str) -> None:
    assert reason in unmet_conditions(_npm_context(**override))


def test_pypi_needs_a_longer_history_in_place_of_publisher_continuity() -> None:
    pypi = _npm_context(
        ecosystem="pypi",
        publisher_seen_before=None,
        install_script_added=None,
        provenance_attested=None,
        previous_provenance_attested=None,
    )

    assert unmet_conditions({**pypi, "prior_version_count": 9}) == ["fewer_than_10_prior_versions"]
    assert unmet_conditions({**pypi, "days_since_first_publish": 300.0}) == [
        "first_published_less_than_365_days_before"
    ]
    assert unmet_conditions(pypi) == []


def test_analysis_attaches_the_signal_when_the_collector_left_context(tmp_path) -> None:
    write_package(tmp_path, files={"index.js": "module.exports = 1;\n"})
    prepared = prepared_for(tmp_path)
    prepared.artifact.metadata[REGISTRY_CONTEXT_METADATA_KEY] = _npm_context()

    bundle = analyze(prepared)

    history = [s for s in bundle.signals if s.signal_type == REGISTRY_HISTORY_SIGNAL_TYPE]
    assert len(history) == 1
    signal = history[0]
    assert signal.run_id == bundle.run_id and signal.artifact_id == bundle.artifact_id
    assert signal.severity is SignalSeverity.INFO
    assert signal.payload["polarity"] == "legitimacy"
    assert signal.payload["established"] is True
    # Evidence that says nothing about what the package does never selects a sandbox run.
    assert select_candidate(bundle, ecosystem="npm").status.value == "skipped"


def test_an_unestablished_history_is_recorded_without_polarity(tmp_path) -> None:
    write_package(tmp_path, files={"index.js": "module.exports = 1;\n"})
    prepared = prepared_for(tmp_path)
    prepared.artifact.metadata[REGISTRY_CONTEXT_METADATA_KEY] = _npm_context(
        prior_version_count=0, publisher_seen_before=None, install_script_added=None
    )

    bundle = analyze(prepared)

    signal = next(s for s in bundle.signals if s.signal_type == REGISTRY_HISTORY_SIGNAL_TYPE)
    assert signal.payload["established"] is False
    assert "polarity" not in signal.payload
    assert signal.payload["unmet"]


def test_a_replayed_sample_without_registry_context_gets_no_signal(tmp_path) -> None:
    write_package(tmp_path, files={"index.js": "module.exports = 1;\n"})

    bundle = analyze(prepared_for(tmp_path))

    assert bundle.outcome is StageOutcome.SUCCEEDED
    assert REGISTRY_HISTORY_SIGNAL_TYPE not in {s.signal_type for s in bundle.signals}


def test_a_failed_analysis_gets_no_history_in_place_of_its_findings(tmp_path) -> None:
    prepared = prepared_for(tmp_path)  # no package.json: SAST cannot read it
    prepared.artifact.metadata[REGISTRY_CONTEXT_METADATA_KEY] = _npm_context()

    bundle = analyze(prepared)

    assert bundle.outcome is not StageOutcome.SUCCEEDED
    assert REGISTRY_HISTORY_SIGNAL_TYPE not in {s.signal_type for s in bundle.signals}

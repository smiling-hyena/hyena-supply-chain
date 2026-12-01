from __future__ import annotations

import importlib.util
from pathlib import Path

SCRIPT = (
    Path(__file__).parents[2]
    / "modules"
    / "llm"
    / "evaluation"
    / "scripts"
    / "report_sast_llm_integration.py"
)
SPEC = importlib.util.spec_from_file_location("report_sast_llm_integration", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def test_stage_metrics_keep_strict_and_relaxed_results_separate() -> None:
    cases = [
        {"ground_truth": "malicious", "label": "MALICIOUS"},
        {"ground_truth": "malicious", "label": "SUSPICIOUS"},
        {"ground_truth": "benign", "label": "BENIGN"},
        {"ground_truth": "benign", "label": "SUSPICIOUS"},
    ]

    metrics = MODULE.stage_metrics(cases, "label")

    assert metrics["strict_accuracy"] == 0.5
    assert metrics["relaxed_accuracy"] == 0.75
    assert metrics["malicious_strict_recall"] == 0.5
    assert metrics["malicious_relaxed_recall"] == 1.0
    assert metrics["benign_specificity"] == 0.5
    assert metrics["benign_false_positive_rate"] == 0.5


def test_result_label_separates_processing_and_parse_errors() -> None:
    assert MODULE.result_label(None) == "ERROR"
    assert MODULE.result_label({"error": "timeout"}) == "ERROR"
    assert MODULE.result_label({"parsed_response": {"verdict": "UNKNOWN"}}) == "PARSE_ERROR"
    assert MODULE.result_label({"parsed_response": {"verdict": "SUSPICIOUS"}}) == "SUSPICIOUS"


def test_cited_ids_walks_nested_model_response() -> None:
    response = {
        "analysis": {
            "evidence_ids": ["E0001"],
            "chain": [{"evidence_ids": ["E0002", 3]}],
        }
    }

    assert MODULE.cited_ids(response) == ["E0001", "E0002"]


def test_timing_includes_total_and_distribution() -> None:
    results = [
        {"elapsed_seconds": 1.0},
        {"elapsed_seconds": 2.0},
        {"elapsed_seconds": 3.0},
    ]

    timing = MODULE.timing(results)

    assert timing["total_seconds"] == 6.0
    assert timing["mean_seconds"] == 2.0
    assert timing["median_seconds"] == 2.0
    assert timing["max_seconds"] == 3.0

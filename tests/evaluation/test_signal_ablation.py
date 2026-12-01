from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[2] / "modules" / "llm" / "evaluation" / "scripts"
SPEC = importlib.util.spec_from_file_location(
    "run_signal_ablation", ROOT / "run_signal_ablation.py"
)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)
ABLATIONS = MODULE.ABLATIONS
nested_forbidden_fields = MODULE.nested_forbidden_fields
truth_records = MODULE.truth_records
separated_result_rows = MODULE.separated_result_rows


def test_ablation_sequence_changes_one_capability_at_a_time() -> None:
    assert ABLATIONS["A"].compact is False
    assert ABLATIONS["B"].split_fixed_prompt is True
    assert ABLATIONS["C"].compact is True
    assert ABLATIONS["D"].cache_prompt is True
    assert ABLATIONS["E"].logprobs is True


def test_nested_evaluator_fields_are_rejected() -> None:
    leaks = nested_forbidden_fields({"safe": [{"nested": {"ground_truth": "MALICIOUS"}}]})
    assert leaks == ["$.safe[0].nested.ground_truth"]


def test_truth_records_requires_frozen_distribution(tmp_path: Path) -> None:
    manifest = tmp_path / "manifest.json"
    manifest.write_text('{"records": []}', encoding="utf-8")
    with pytest.raises(ValueError, match="expected frozen 100-sample distribution"):
        truth_records(manifest)


def test_separated_result_rows_keep_raw_and_final_judgments_independent() -> None:
    raw, final = separated_result_rows(
        {
            "sample_id": "synthetic-001",
            "ecosystem": "npm",
            "configuration": "E",
            "ground_truth": "MALICIOUS",
            "elapsed_seconds": 1.2,
            "raw_model_label": "suspicious",
            "model_risk_score": 0.6,
            "model_confidence": 0.8,
            "valid_evidence_ids": 2,
            "final_label": "malicious",
            "postprocess_elapsed_seconds": 0.003,
            "total_pipeline_elapsed_seconds": 1.203,
            "adjudication_records": [{"rule_id": "synthetic"}],
            "error": None,
        }
    )

    assert raw["raw_model_label"] == "suspicious"
    assert "final_label" not in raw
    assert final["final_label"] == "malicious"
    assert "raw_model_label" not in final
    assert "ground_truth" not in raw
    assert "ground_truth" not in final

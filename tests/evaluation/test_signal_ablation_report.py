from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).parents[2] / "modules" / "llm" / "evaluation" / "scripts"
SPEC = importlib.util.spec_from_file_location(
    "report_signal_ablation", ROOT / "report_signal_ablation.py"
)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


def test_report_keeps_model_and_rule_results_separate() -> None:
    raw = [
        {
            "sample_id": "synthetic-malicious",
            "raw_model_label": "suspicious",
            "elapsed_seconds": 1.0,
            "model_probability_score": 0.7,
            "error": None,
        },
        {
            "sample_id": "synthetic-benign",
            "raw_model_label": "benign",
            "elapsed_seconds": 2.0,
            "error": None,
        },
    ]
    final = [
        {
            "sample_id": "synthetic-malicious",
            "final_label": "malicious",
            "postprocess_elapsed_seconds": 0.01,
            "total_pipeline_elapsed_seconds": 1.01,
        },
        {
            "sample_id": "synthetic-benign",
            "final_label": "benign",
            "postprocess_elapsed_seconds": 0.02,
            "total_pipeline_elapsed_seconds": 2.02,
        },
    ]

    report = MODULE.render_report(
        candidate="synthetic",
        raw_rows=raw,
        final_rows=final,
        truth={"synthetic-malicious": "MALICIOUS", "synthetic-benign": "BENIGN"},
        sast_rows=[
            {"sample_id": "synthetic-malicious", "sast_elapsed_seconds": 0.4},
            {"sample_id": "synthetic-benign", "sast_elapsed_seconds": 0.6},
        ],
    )

    assert "Model raw verdict" in report
    assert "After rules" in report
    assert "1.500s" in report
    assert "SAST total: 1.000s" in report
    assert "synthetic-malicious" not in report

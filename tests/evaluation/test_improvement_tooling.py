from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[2] / "modules" / "llm" / "evaluation" / "scripts"


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DIAGNOSE = load("diagnose_verdict_collapse")
MANIFEST = load("build_evaluation_manifest")
ABLATIONS = load("compare_ablations")


def test_diagnostic_groups_no_evidence_and_contradictory_suspicious() -> None:
    truth = {"has_sast_evidence": False, "sast_signals": [], "install_hook_signal": False}
    raw = {
        "parsed_response": {
            "verdict": "SUSPICIOUS",
            "confidence": 0,
            "evidence_ids": [],
        }
    }

    result = DIAGNOSE.groups(truth, {"files": []}, raw)

    assert "no_sast_evidence" in result
    assert "confidence_verdict_contradiction" in result


def test_manifest_dataset_parser_requires_a_known_role() -> None:
    role, inputs, truth = MANIFEST.parse_dataset("holdout=inputs.jsonl,truth.jsonl")

    assert role == "holdout"
    assert inputs == Path("inputs.jsonl")
    assert truth == Path("truth.jsonl")


def test_ablation_quality_gates_keep_strict_and_relaxed_requirements() -> None:
    assert ABLATIONS.gate("benign_false_positive_rate", 0.2)
    assert ABLATIONS.gate("malicious_relaxed_recall", 0.8)
    assert not ABLATIONS.gate("malicious_strict_recall", 0.0)


def test_ablation_flattens_integration_report_metrics() -> None:
    metrics = ABLATIONS.flatten_metrics(
        {
            "postprocessed": {
                "benign_false_positive_rate": 0.1,
                "malicious_relaxed_recall": 0.9,
                "malicious_strict_recall": 0.2,
            },
            "json": {"results": 10, "parse_successes": 10},
            "grounding": {"citation_match_rate": 1.0},
        }
    )

    assert metrics["parse_success_rate"] == 1.0
    assert metrics["evidence_id_match_rate"] == 1.0
    assert metrics["benign_false_positive_rate"] == 0.1


def test_manifest_main_hashes_and_seals_a_holdout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    inputs = tmp_path / "inputs.jsonl"
    truth = tmp_path / "truth.jsonl"
    output = tmp_path / "manifest.json"
    inputs.write_text('{"sample_id":"H001"}\n', encoding="utf-8")
    truth.write_text(
        '{"sample_id":"H001","ground_truth":"benign","ecosystem":"pypi"}\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "build_evaluation_manifest.py",
            "--dataset",
            f"holdout={inputs},{truth}",
            "--output",
            str(output),
            "--input-variant",
            "signal-context-v1",
            "--prompt-version",
            "prompt-v1",
            "--policy-version",
            "policy-v1",
            "--model",
            "fixture-model",
            "--settings-hash",
            "0" * 64,
            "--seal-holdout",
        ],
    )

    assert MANIFEST.main() == 0
    manifest = json.loads(output.read_text(encoding="utf-8"))
    assert manifest["datasets"][0]["role"] == "holdout"
    assert manifest["datasets"][0]["sealed"] is True
    assert len(manifest["datasets"][0]["sample_ids_sha256"]) == 64

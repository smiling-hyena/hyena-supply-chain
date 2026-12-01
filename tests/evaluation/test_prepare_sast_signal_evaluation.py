from __future__ import annotations

import importlib.util
from pathlib import Path

SCRIPT = (
    Path(__file__).parents[2]
    / "modules"
    / "llm"
    / "evaluation"
    / "scripts"
    / "prepare_sast_signal_evaluation.py"
)
SPEC = importlib.util.spec_from_file_location("prepare_sast_signal_evaluation", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def test_visible_record_removes_identity_and_keeps_sast_evidence() -> None:
    record = {
        "archive": "malicious_intent/example.zip",
        "package": "demo",
        "version": "1.0",
        "verdict": "escalate_to_dast",
        "signals": ["py-install-hook"],
        "findings": [
            {
                "rule_id": "py-install-hook",
                "tier": "context",
                "entry_point": "build",
                "location": "tmp/tmp123/demo/setup.py",
                "line": 4,
                "excerpt": "setup(cmdclass={'install': CustomInstall})",
                "details": {},
            }
        ],
    }

    visible, truth = MODULE.visible_record(record, "P123", 160, 240)
    MODULE.validate_visible(visible)

    assert visible["package_name"] is None
    assert visible["version"] is None
    assert "sast_verdict" not in visible
    assert visible["files"][0]["path"] == "demo/setup.py"
    segment = visible["files"][0]["evidence_segments"][0]
    assert segment["id"] == "E0001"
    assert segment["signal_type"] == "py-install-hook"
    assert truth["sast_verdict"] == "escalate_to_dast"
    assert visible["model_visible_characters"] <= 12_000


def test_visible_record_represents_no_signal_without_guessing() -> None:
    record = {
        "project": "safe-demo",
        "version": "2.0",
        "verdict": "benign",
        "signals": [],
        "findings": [],
    }

    visible, truth = MODULE.visible_record(record, "P456", 160, 240)

    assert visible["files"][0]["path"] == "__sast__/no-signals"
    assert visible["files"][0]["evidence_segments"][0]["signal_type"] == "NO_SAST_SIGNAL"
    assert visible["limitations"] == [
        "SAST produced no package evidence; do not infer malicious behavior."
    ]
    assert truth["has_sast_evidence"] is False


def test_visible_record_applies_model_character_budget() -> None:
    record = {
        "project": "large-demo",
        "version": "3.0",
        "verdict": "benign",
        "signals": ["py-process-execution"],
        "findings": [
            {
                "signal_type": "py-process-execution",
                "tier": "context",
                "entry_point": "runtime",
                "evidence": [
                    {
                        "location": f"large-demo/file-{index}.py",
                        "line": index + 1,
                        "excerpt": "x" * 200,
                    }
                    for index in range(20)
                ],
            }
        ],
    }

    visible, _ = MODULE.visible_record(record, "P789", 160, 240, 2_000)

    assert visible["model_visible_characters"] <= 2_000
    assert visible["sast_evidence_truncated"] is True


def test_normalized_path_rejects_label_component() -> None:
    try:
        MODULE.normalized_path("malicious_intent/demo/setup.py", "demo")
    except ValueError as error:
        assert "label-bearing" in str(error)
    else:
        raise AssertionError("expected label-bearing path rejection")

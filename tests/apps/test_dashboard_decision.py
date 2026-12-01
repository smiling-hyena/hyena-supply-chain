"""Decision rule summaries are Korean, recorded, and do not imply unrecorded effects."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
HIGH = "HIGH_PROBABILITY_SCORE_SUSPICIOUS_PRIORITY"
CAP = "SUSPICIOUS_RISK_BELOW_VERIFIED_MALICIOUS"


def present(rules: list[dict]) -> list[dict]:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is needed for dashboard presentation checks")
    program = """
        globalThis.$t=text=>text;
        globalThis.$tf=(text,...fields)=>text.replace(/\{(\d+)\}/g,(m,i)=>fields[i]);
        const fs=require('fs'),p=require('./apps/dashboard/assets/presentation.js');
        const rules=JSON.parse(fs.readFileSync(0,'utf8'));
        process.stdout.write(JSON.stringify(rules.map(r=>p.rulePresentation(r))));
    """
    result = subprocess.run(
        [node, "-e", program],
        cwd=ROOT,
        input=json.dumps(rules),
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
    )
    return json.loads(result.stdout)


def fact_text(rule: dict) -> str:
    return " ".join(f"{fact['label']} {fact['value']}" for fact in rule["facts"])


def test_rule_presentations_localize_ids_and_only_explain_recorded_changes():
    high_reason = (
        "probability_score was at or above the exploratory high-probability "
        "threshold (0.85) without a verified complete chain; risk_score/confidence "
        "were raised for review priority and the label was not escalated to malicious."
    )
    capped_reason = (
        "risk_score 0.905 was capped at 0.89: without a verified harmful chain "
        "a suspicious verdict stays below the 0.9 floor of a verified malicious one."
    )
    cases = [
        {
            "id": HIGH,
            "version": "policy-20",
            "state": "applied",
            "applied": True,
            "reason": high_reason,
            "before": "suspicious",
            "after": "suspicious",
        },
        {
            "id": CAP,
            "version": "policy-20",
            "state": "applied",
            "applied": True,
            "reason": capped_reason,
            "before": "suspicious",
            "after": "suspicious",
        },
        {
            "id": HIGH,
            "version": "policy-20",
            "state": "applied",
            "applied": True,
            "reason": "Recorded priority rule without a threshold value.",
            "before": "suspicious",
            "after": "suspicious",
        },
        {
            "id": HIGH,
            "version": "policy-20",
            "state": "unknown",
            "applied": None,
            "reason": high_reason,
            "before": "suspicious",
            "after": "malicious",
        },
        {
            "id": CAP,
            "version": "policy-20",
            "state": "failed",
            "applied": False,
            "failureReason": "synthetic execution failure",
            "reason": capped_reason,
            "before": "suspicious",
            "after": "malicious",
        },
        {
            "id": HIGH,
            "version": "policy-20",
            "state": "not_applied",
            "applied": False,
            "reason": high_reason,
            "before": "suspicious",
            "after": "malicious",
        },
    ]

    results = present(cases)
    assert len(results) == len(cases)
    for source, result in zip(cases, results, strict=True):
        assert source["id"] not in result["title"]
        assert result["title"].strip()
        assert result["description"].strip()

    assert "Model score 0.85 or higher" in fact_text(results[0])
    assert "Risk adjustment" in fact_text(results[1])
    assert "90.5" in fact_text(results[1]) and "89" in fact_text(results[1])
    assert "Model score 0.85 or higher" not in fact_text(results[2])
    for result in results[3:]:
        assert result["facts"] == []

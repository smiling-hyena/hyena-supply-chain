"""Overview grouping and summaries preserve recorded evidence and missing-data semantics."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def evaluate(report):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js is needed for presentation checks")
    result = subprocess.run(
        [
            node,
            "-e",
            """
        globalThis.$t=text=>text;
        globalThis.$tf=(text,...fields)=>text.replace(/\{(\d+)\}/g,(m,i)=>fields[i]);
        const fs=require('fs'),p=require('./apps/dashboard/assets/presentation.js');
        const raw=JSON.parse(fs.readFileSync(0,'utf8')),before=JSON.stringify(raw);
        const r=p.fromMock(raw);
        process.stdout.write(JSON.stringify({
            groups:p.citationGroups(r,r.final.citations).map(g=>g.ids),
            summary:p.overviewSummary(r),dastCount:p.count(r.dast),
            rawDastCount:r.dast.signals.length,
            summaryFound:!!p.findSignal(r,'aggregate'),
            limitationsKnown:r.limitationsKnown,unchanged:JSON.stringify(raw)===before
        }));
        """,
        ],
        input=json.dumps(report),
        text=True,
        capture_output=True,
        check=True,
        cwd=ROOT,
        timeout=15,
    )
    return json.loads(result.stdout)


def test_groups_by_rule_and_source_without_losing_individual_references():
    report = {
        "final": {
            "label": "suspicious",
            "reason": "An English model rationale",
            "citations": ["a", "b", "c", "d", "missing"],
        },
        "sast": {
            "signals": [
                {"id": "a", "ruleId": "one", "title": "Environment variable access"},
                {"id": "b", "ruleId": "one", "title": "Environment variable access"},
                {"id": "c", "ruleId": "two", "title": "Environment variable access"},
            ]
        },
        "dast": {"signals": [{"id": "d", "ruleId": "one", "title": "Environment variable access"}]},
    }
    result = evaluate(report)
    assert result["groups"] == [["a", "b"], ["c"], ["d"], ["missing"]]
    assert result["summary"] == "An English model rationale"
    assert result["unchanged"]


def test_dynamic_count_excludes_aggregate_but_citations_can_still_find_it():
    result = evaluate(
        {
            "final": {"label": "suspicious", "citations": ["aggregate"]},
            "sast": {"signals": []},
            "dast": {
                "signals": [
                    {"id": "aggregate", "rawType": "dast-summary", "summary": True},
                    {
                        "id": "observation",
                        "rawType": "dast.npm.module.require",
                        "title": "Module load",
                    },
                ]
            },
        }
    )
    assert result["dastCount"] == 1
    assert result["rawDastCount"] == 2 and result["summaryFound"]
    assert result["summary"] == "No verdict reason was recorded"
    assert result["unchanged"]


def test_unknown_collections_are_not_rendered_as_empty():
    result = evaluate(
        {
            "final": {"label": "inconclusive", "citations": None},
            "sast": {"signals": None},
            "dast": {"signals": None},
            "limitations": [],
            "limitationsKnown": False,
        }
    )
    assert result["dastCount"] is None
    assert result["limitationsKnown"] is False
    assert result["summary"] == "No verdict reason was recorded"


def test_short_korean_reason_retains_the_recorded_qualification():
    result = evaluate(
        {
            "final": {
                "label": "inconclusive",
                "reason": "Observation is incomplete, so no decision can be made.",
                "citations": [],
            },
            "sast": {"signals": []},
            "dast": {"signals": []},
            "limitations": [],
        }
    )
    assert result["summary"] == "Observation is incomplete, so no decision can be made."
    assert result["dastCount"] == 0 and result["limitationsKnown"]


@pytest.mark.parametrize(
    "reason",
    [
        "No external transmission of credentials was confirmed, and only token access signals "
        "were observed. Without an execution path linked to the install script, the package "
        "cannot be declared malicious. No external requests were confirmed either, so the "
        "verdict should wait until more evidence is available.",
        "Although the package reads a token, no external transfer was observed. "
        "Without an install-linked execution path, it cannot be called malicious; "
        "the verdict should be reviewed if further evidence becomes available.",
    ],
)
def test_long_recorded_rationale_preserves_language_negation_and_conditions(reason):
    result = evaluate(
        {
            "final": {"label": "suspicious", "reason": reason, "citations": ["signal"]},
            "sast": {"signals": [{"id": "signal", "title": "Credential access"}]},
            "dast": {"signals": []},
        }
    )
    assert result["summary"] == reason


def test_absent_verdict_and_absent_reason_have_distinct_messages():
    missing_reason = evaluate(
        {
            "final": {"label": "inconclusive", "reason": None, "citations": []},
            "sast": {"signals": []},
            "dast": {"signals": []},
        }
    )
    missing_verdict = evaluate(
        {
            "final": {"label": None, "reason": None, "citations": []},
            "sast": {"signals": []},
            "dast": {"signals": []},
        }
    )
    assert missing_reason["summary"] == "No verdict reason was recorded"
    assert missing_verdict["summary"] == "No final verdict was recorded"

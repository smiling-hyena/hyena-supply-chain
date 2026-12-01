"""Signal headings and descriptions must be distinct and grounded in recorded data."""

import ast
import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def describe(cases):
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is needed for dashboard presentation checks")
    program = """
        globalThis.$t=text=>text;
        globalThis.$tf=(text,...fields)=>text.replace(/\{(\d+)\}/g,(m,i)=>fields[i]);
        const fs=require('fs'),p=require('./apps/dashboard/assets/presentation.js');
        const cases=JSON.parse(fs.readFileSync(0,'utf8'));
        process.stdout.write(JSON.stringify(cases.map(({id,payload={}})=>({
            title:p.signalTitle(id,payload),description:p.signalDescription(id,payload)
        }))));
    """
    result = subprocess.run(
        [node, "-e", program],
        cwd=ROOT,
        input=json.dumps(cases),
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
    )
    return json.loads(result.stdout)


def test_static_pattern_catalogue_has_short_headings_and_separate_descriptions():
    tree = ast.parse((ROOT / "modules/sast/src/hyena_sast/npm_patterns.py").read_text())
    cases = []
    for call in ast.walk(tree):
        if not (
            isinstance(call, ast.Call)
            and isinstance(call.func, ast.Name)
            and call.func.id == "Pattern"
        ):
            continue
        values = {
            keyword.arg: keyword.value.value
            for keyword in call.keywords
            if isinstance(keyword.value, ast.Constant)
        }
        cases.append({"id": values["id"], "payload": {"description": values["description"]}})
    assert len(cases) > 50
    for case, result in zip(cases, describe(cases), strict=True):
        assert "\u2014" not in result["title"] and "\u2013" not in result["title"], case["id"]
        assert result["title"] != result["description"], case["id"]
        assert result["description"][-1] not in ":;,-—", case["id"]
        assert "separate detail" not in result["description"], case["id"]


def test_recorded_details_take_precedence_over_generic_copy():
    result = describe(
        [
            {
                "id": "reads-mcp-config",
                "payload": {"reason": "Separate detail confirmed in this call."},
            },
            {
                "id": "reads-mcp-config",
                "payload": {"description": "Detail from inspecting a specific MCP configuration."},
            },
        ]
    )
    assert result[0]["description"] == "Separate detail confirmed in this call"
    assert result[1]["description"] == "Detail from inspecting a specific MCP configuration"


def test_unconfirmed_names_and_sandbox_events_do_not_imply_package_actions():
    result = describe(
        [
            {"id": "py-reads-secret-env", "payload": {"confirmed_source": False}},
            {"id": "py-reads-secret-env", "payload": {"confirmed_source": True}},
            {"id": "dast.npm.process.execve", "payload": {"detail": {"harness": True}}},
            {"id": "unrecognized-rule", "payload": {"title": "Check item — extra label"}},
        ]
    )
    assert "name" in result[0]["description"]
    assert "statement that reads" in result[1]["description"]
    assert "analysis environment or an install tool" in result[2]["description"]
    assert result[3]["title"] == "Check item"
    assert result[3]["description"] == "No separate detail was recorded in the report"

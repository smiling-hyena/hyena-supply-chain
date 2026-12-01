"""npm rule definition defects: checks that the same behavior does not get different verdicts because of the shape of a rule. Uses synthetic fixtures only."""

from __future__ import annotations

import pytest
from hyena_sast.analyzer import analyze_package_dir
from hyena_sast.npm_attack_phases import TECHNIQUE_TACTICS
from hyena_sast.npm_patterns import PATTERNS, scan_content_for_patterns

from tests.sast.test_analyzer import write_package

JS_HOOK = "require('child_process').execSync('echo hi');\n"
PY_HOOK = "import subprocess\nsubprocess.run(['echo', 'hi'])\n"


def _ids(source: str) -> set[str]:
    return {hit.pattern.id for hit in scan_content_for_patterns(source, javascript=True)}


def _preinstall_verdict(root, command: str, filename: str, source: str) -> str:
    package_dir = write_package(root, scripts={"preinstall": command}, files={filename: source})
    return analyze_package_dir(package_dir).verdict


# 1. Language symmetry: if a preinstall hook runs one child process, JS and Python must give the
# same verdict.


def test_js_preinstall_child_process_escalates(tmp_path) -> None:
    assert _preinstall_verdict(tmp_path, "node hook.js", "hook.js", JS_HOOK) == "escalate_to_dast"


def test_python_preinstall_subprocess_escalates_like_js(tmp_path) -> None:
    js = _preinstall_verdict(tmp_path / "js", "node hook.js", "hook.js", JS_HOOK)
    py = _preinstall_verdict(tmp_path / "py", "python3 hook.py", "hook.py", PY_HOOK)
    assert (js, py) == ("escalate_to_dast", "escalate_to_dast")


def test_every_rule_technique_has_a_tactic() -> None:
    missing = {
        technique
        for pattern in PATTERNS
        for technique in pattern.mitre
        if technique not in TECHNIQUE_TACTICS
    }
    assert missing == set()


# 2. child-process-spawn: `node:`-prefixed require and un-prefixed `exec(` and `spawn(` calls


@pytest.mark.parametrize(
    "source",
    [
        "const { exec } = require('node:child_process'); exec('ls');",
        "const { spawn } = require('node:child_process'); spawn('ls');",
        "require('child_process');",
        "import { spawn } from 'node:child_process';",
    ],
)
def test_child_process_use_fires(source) -> None:
    assert "child-process-spawn" in _ids(source)


@pytest.mark.parametrize(
    "source",
    [
        "const m = /a/.exec(str);",
        "execSyn(x);",
    ],
)
def test_lookalike_calls_do_not_fire(source) -> None:
    assert "child-process-spawn" not in _ids(source)


# 3. reads-env-vars: `process.env.HOME` is counted only as one reads-homedir


@pytest.mark.parametrize(
    "source, expected",
    [
        ("const h = process.env.HOME;", {"reads-homedir"}),
        ("const h = process.env.USERPROFILE;", {"reads-homedir"}),
        ("const p = process.env.PATH;", {"reads-env-vars"}),
        ("const b = process.env.HOMEBREW_PREFIX;", {"reads-env-vars"}),
        (
            "const h = process.env.HOME; const t = process.env.TOKEN;",
            {"reads-homedir", "reads-env-vars"},
        ),
    ],
)
def test_home_env_read_is_counted_once(source, expected) -> None:
    assert _ids(source) == expected


# 4. charcode-string-assembly: a call that assembles only control characters does not fire


@pytest.mark.parametrize(
    "source",
    [
        "const s = String.fromCharCode(0,1,0,0);",
        "const s = String.fromCharCode(0x00,0x01,0x00,0x00);",
        "const s = String.fromCharCode(10);",
    ],
)
def test_control_only_charcode_assembly_does_not_fire(source) -> None:
    assert "charcode-string-assembly" not in _ids(source)


@pytest.mark.parametrize(
    "source",
    [
        "const s = String.fromCharCode(111,115);",
        "const s = String.fromCharCode(0,1,0,65);",
        "const s = String.fromCharCode(72, 101, x);",
    ],
)
def test_printable_charcode_assembly_fires(source) -> None:
    assert "charcode-string-assembly" in _ids(source)

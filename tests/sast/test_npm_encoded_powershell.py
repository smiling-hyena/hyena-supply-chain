"""Encoded command detection over inert text; no fixture program is executed."""

import base64
import json

import pytest
from hyena_sast import npm_jsast as jsast
from hyena_sast.analyzer import analyze_package_dir
from hyena_sast.npm_patterns import SignalTier, scan_content_for_patterns

RULE = "powershell-encoded-command"
ENCODED = base64.b64encode("Write-Output 'fixture'".encode("utf-16-le")).decode()


def hits(source, *, javascript=True):
    return [
        hit
        for hit in scan_content_for_patterns(source, javascript=javascript)
        if hit.pattern.id == RULE
    ]


@pytest.mark.parametrize("program", ["powershell", "powershell.exe", "pwsh", "PwSh.ExE"])
@pytest.mark.parametrize("switch", ["e", "ec", "en", "enc", "enco", "EncodedCommand"])
def test_encoded_command_in_a_process_argument(program, switch):
    source = f"const {{exec}} = require('child_process'); exec('{program} -{switch} {ENCODED}');"
    found = hits(source)
    assert len(found) == 1
    assert found[0].pattern.tier == SignalTier.EVASION


@pytest.mark.parametrize(
    "options",
    [
        "",
        "-ep bypass ",
        "-ExecutionPolicy RemoteSigned -NoProfile ",
        "-nop -w hidden ",
        "-NoLogo -NonInteractive ",
    ],
)
def test_supported_options_and_quoted_payload(options):
    command = f'powershell {options}-enc "{ENCODED}"'
    source = "const cp = require('node:child_process'); cp.execSync(" + json.dumps(command) + ");"
    assert hits(source)


@pytest.mark.parametrize(
    "binding,call",
    [
        ("const {exec: run} = require('node:child_process');", "run"),
        ("import {exec as run} from 'child_process';", "run"),
        ("import * as child from 'node:child_process';", "child.execSync"),
    ],
)
def test_bound_execution_aliases(binding, call):
    assert hits(f"{binding} {call}('powershell -enc {ENCODED}');")


def test_assignment_before_execution_keeps_original_evidence_location():
    source = (
        f"// non-ASCII prefix\nconst {{exec}} = require('child_process');\nlet "
        f"command;\ncommand = 'powershell -ep bypass -e {ENCODED}';\nexec(command);"
    )
    found = hits(source)
    assert len(found) == 1
    assert found[0].match.start() == source.index("powershell")


@pytest.mark.parametrize(
    "template",
    [
        "// CMD\nconst x = 1;",
        "const example = 'CMD';",
        "console.log('CMD');",
        "const fs = require('fs'); fs.readFileSync('CMD');",
        "const cp = require('child_process'); cp.exec('echo fixture', {cwd: 'CMD'});",
        "function exec(x) { return x; } exec('CMD');",
        "const {exec} = require('child_process'); function f(exec) { exec('CMD'); }",
        "const {exec} = require('child_process'); exec = console.log; exec('CMD');",
        "const cp = require('child_process'); cp.exec = console.log; cp.exec('CMD');",
        "const {exec} = require('child_process'); exec('echo CMD');",
        "const {exec} = require('child_process'); let command = 'CMD'; command = 'echo fixture'; "
        "exec(command);",
        "const {exec} = require('child_process'); const command = 'CMD'; exec('echo fixture');",
        "const {exec} = require('child_process'); exec(command); const command = 'CMD';",
        "function setup() { const {exec} = require('child_process'); } exec('CMD');",
        "const {exec} = require('child_process'); function setup() { const command = 'CMD'; } "
        "exec(command);",
        "const {exec} = require('child_process'); { const command = 'CMD'; } exec(command);",
        "exec('CMD'); const {exec} = require('child_process');",
        "const {exec} = require('child_process'); const f = function exec() { exec('CMD'); };",
        "const cp = require('child_process'); delete cp.exec; cp.exec('CMD');",
        "const {exec} = require('child_process'); let command; command += 'CMD'; exec(command);",
        "const cp = require('child_process'); const C = class cp { static query() { "
        "cp.exec('CMD'); } };",
    ],
)
def test_nonexecution_and_unproven_binding_boundaries(template):
    assert not hits(template.replace("CMD", f"powershell -enc {ENCODED}"))


@pytest.mark.parametrize(
    "command",
    [
        f"powershell -EncodedArguments {ENCODED}",
        f"powershell -File helper.ps1 -enc {ENCODED}",
        f"powershell -Command Write-Output -enc {ENCODED}",
        f"notpowershell -enc {ENCODED}",
        "powershell -enc Zm9v",  # Not a UTF-16LE command.
        "powershell -enc " + "A" * 63,  # Invalid padding.
        "powershell -enc " + base64.b64encode(b"\x00\xd8" * 20).decode(),
    ],
)
def test_invalid_or_noncommand_parameters(command):
    source = "const {exec} = require('child_process'); exec(" + json.dumps(command) + ");"
    assert not hits(source)


def test_unavailable_ast_does_not_invent_an_execution_binding(monkeypatch):
    jsast._shell_command_literal_spans.cache_clear()
    monkeypatch.setattr(jsast, "_tree", lambda source: None)
    try:
        assert not hits(
            f"const {{exec}} = require('child_process'); exec('powershell -enc {ENCODED}');"
        )
    finally:
        jsast._shell_command_literal_spans.cache_clear()


@pytest.mark.parametrize(
    "prefix,expected", [("", True), ("echo fixture && ", True), ("echo ", False), ("# ", False)]
)
def test_shell_command_position(prefix, expected):
    assert bool(hits(prefix + f"powershell -enc {ENCODED}", javascript=False)) is expected


@pytest.mark.parametrize(
    "template",
    [
        'echo "documentation; CMD"',
        "echo 'documentation && CMD'",
        "# documentation; CMD",
        "# documentation | CMD",
        'printf "example\nCMD"',
        "echo example\\; CMD",
        "cat <<'EOF'\nCMD\nEOF\n",
        'echo "unterminated\nCMD',
    ],
)
def test_shell_quotes_comments_and_unproven_context_do_not_execute(template):
    assert not hits(template.replace("CMD", f"powershell -enc {ENCODED}"), javascript=False)


@pytest.mark.parametrize(
    "prefix",
    [
        'echo "documentation; ignored"; ',
        "# documentation; ignored\n",
        'printf "example" | ',
        "exec ",
    ],
)
def test_real_shell_command_after_complete_boundary_is_retained(prefix):
    assert hits(prefix + f"powershell -enc {ENCODED}", javascript=False)


def test_non_js_streaming_fragment_is_not_a_proven_command():
    found = scan_content_for_patterns(f"powershell -enc {ENCODED}", verify_ast=False)
    assert not any(hit.pattern.id == RULE for hit in found)


def test_later_unproven_shell_construct_does_not_erase_completed_command():
    source = f"powershell -enc {ENCODED}\ncat <<'EOF'\nfixture\nEOF\n"
    assert hits(source, javascript=False)


def test_streaming_without_ast_does_not_start_binding_analysis(monkeypatch):
    source = f"const {{exec}} = require('child_process'); exec('powershell -enc {ENCODED}');"

    def forbidden(*args):
        pytest.fail("verify_ast=False must not start binding analysis")

    monkeypatch.setattr(jsast, "is_shell_command_argument", forbidden)
    found = scan_content_for_patterns(source, javascript=True, verify_ast=False)
    assert not any(hit.pattern.id == RULE for hit in found)


@pytest.mark.parametrize("install", [False, True])
def test_package_reports_encoded_execution_without_claiming_confirmed_malware(tmp_path, install):
    manifest: dict[str, object] = {"name": "inert-fixture", "version": "1.0.0", "main": "index.js"}
    if install:
        manifest["scripts"] = {"postinstall": "node index.js"}
    (tmp_path / "package.json").write_text(json.dumps(manifest))
    (tmp_path / "index.js").write_text(
        f"const {{exec}} = require('child_process'); exec('powershell -enc {ENCODED}');"
    )
    report = analyze_package_dir(tmp_path)
    found = [finding for finding in report.findings if finding.flag_id == RULE]
    assert len(found) == 1
    assert found[0].tier == SignalTier.EVASION
    assert found[0].entry_point == ("postinstall" if install else "runtime")
    assert report.verdict == "escalate_to_dast"

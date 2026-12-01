"""`encoded-payload-execution` keeps its grade only when the decode target is a literal embedded in the file.

Decoding and executing a literal (or a constant holding a literal) is `high_confidence` and `critical`, and the description states
"literal embedded in the file". If the decode target is a value built at run time (a variable, function argument, template interpolation),
the grade stays the same and the description states that fact: a dropper that decodes and executes a downloaded value has this shape.
`eval` or `new Function` without decoding is not this signal. When judged by text only without a syntax tree (large files, fragment
scans), it is lowered if the execution call is inside a string or the execution argument is not connected to the decode text.
The decoded result is a harmless string and the analyzer does not execute code.
"""

from __future__ import annotations

import base64
import json

import pytest
from hyena_sast.analyzer import analyze_package_dir
from hyena_sast.npm_patterns import SignalTier, scan_content_for_patterns

FLAG = "encoded-payload-execution"
SCRIPT = "".join(f"console.log('fixture step {i}');\n" for i in range(6))
BLOB = base64.b64encode(SCRIPT.encode()).decode()
HEX = SCRIPT.encode().hex()
assert 200 <= len(BLOB) < 300


def _package(tmp_path, source: str):
    package_dir = tmp_path / "package"
    package_dir.mkdir()
    manifest = {"name": "fixture-pkg", "version": "1.0.0", "main": "index.js"}
    (package_dir / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
    (package_dir / "index.js").write_text(source, encoding="utf-8")
    return package_dir


def _encoded(tmp_path, source: str):
    report = analyze_package_dir(_package(tmp_path, source))
    return [finding for finding in report.findings if finding.flag_id == FLAG]


def _text_hits(source: str):
    return [
        hit
        for hit in scan_content_for_patterns(source, javascript=True, verify_ast=False)
        if hit.pattern.id == FLAG
    ]


LITERAL_SHAPES = {
    "constant-decoded-into-function": (
        f"const encodedPayload = '{BLOB}';\n"
        "const decodedCode = Buffer.from(encodedPayload, 'base64').toString('utf8');\n"
        "new Function('require', 'module', decodedCode)(require, module);\n"
    ),
    "inline-atob-eval": f"eval(atob('{BLOB}'));\n",
    "inline-buffer-eval": f"eval(Buffer.from('{BLOB}', 'base64').toString());\n",
    "short-constant-decoded": (
        "const k = 'Y29uc29sZS5sb2coImhpIik7';\neval(Buffer.from(k, 'base64').toString());\n"
    ),
    "inline-hex-function": (f"new Function(Buffer.from('{HEX[:240]}', 'hex').toString())();\n"),
}


@pytest.mark.parametrize("source", list(LITERAL_SHAPES.values()), ids=list(LITERAL_SHAPES))
def test_a_decoded_literal_that_is_executed_keeps_its_grade(tmp_path, source) -> None:
    findings = _encoded(tmp_path, source)

    assert len(findings) == 1
    assert findings[0].tier is SignalTier.HIGH_CONFIDENCE
    assert findings[0].severity.value == "critical"
    assert findings[0].scored is True


@pytest.mark.parametrize("source", list(LITERAL_SHAPES.values()), ids=list(LITERAL_SHAPES))
def test_a_decoded_literal_says_the_payload_is_in_the_file(tmp_path, source) -> None:
    findings = _encoded(tmp_path, source)

    assert "the decoded value is a literal embedded in the file" in findings[0].description


RUNTIME_SHAPES = {
    "argument-decoded-into-eval": (
        "module.exports = function run(payload) {\n"
        "  const code = Buffer.from(payload, 'base64').toString();\n"
        "  return eval(code);\n"
        "};\n"
    ),
    "argument-decoded-into-function": (
        "module.exports = (payload) => new Function(Buffer.from(payload, 'base64').toString())();\n"
    ),
    "environment-decoded-into-eval": (
        "const code = Buffer.from(process.env.FIXTURE_SCRIPT || '', 'base64').toString();\n"
        "eval(code);\n"
    ),
}


@pytest.mark.parametrize("source", list(RUNTIME_SHAPES.values()), ids=list(RUNTIME_SHAPES))
def test_a_value_made_at_run_time_keeps_its_grade(tmp_path, source) -> None:
    findings = _encoded(tmp_path, source)

    assert len(findings) == 1
    assert findings[0].tier is SignalTier.HIGH_CONFIDENCE
    assert findings[0].severity.value == "critical"
    assert findings[0].scored is True
    assert "the decoded value is built at runtime" in findings[0].description


NO_DECODE_SHAPES = {
    "eval-of-callback-argument": (
        "const enc = Buffer.from(input, 'base64');\n"
        "const fns = fnArrStr.map((fn) => eval(fn));\n"
        "module.exports = { enc, fns };\n"
    ),
    "function-import-helper": (
        "const data = Buffer.from(raw, 'base64');\n"
        "const dynamicImport = new Function('specifier', 'return import(specifier)');\n"
        "module.exports = { data, dynamicImport };\n"
    ),
    "own-script-to-child-node": (
        "const { execSync } = require('child_process');\n"
        "const fs = require('fs');\n"
        "const script = fs.readFileSync(__dirname + '/worker.js', 'utf8');\n"
        "const encoded = Buffer.from(script).toString('base64');\n"
        "execSync(`node -e \"eval(Buffer.from('${encoded}','base64').toString())\"`);\n"
    ),
}


@pytest.mark.parametrize("source", list(NO_DECODE_SHAPES.values()), ids=list(NO_DECODE_SHAPES))
def test_an_execution_without_a_decoded_payload_does_not_fire(tmp_path, source) -> None:
    assert _encoded(tmp_path, source) == []


# Text-based judgment without a syntax tree: files over 4MiB and fragment scans take this path.
TEXT_LOWERED = {
    "eval-of-callback-argument": (
        "const enc = Buffer.from(input, 'base64');\nconst fns = fnArrStr.map((fn) => eval(fn));\n"
    ),
}


@pytest.mark.parametrize("source", list(TEXT_LOWERED.values()), ids=list(TEXT_LOWERED))
def test_text_only_scan_lowers_what_it_cannot_tie_to_a_literal(source) -> None:
    hits = _text_hits(source)

    assert hits
    assert all(hit.lowered for hit in hits)


@pytest.mark.parametrize(
    "source",
    [
        f"eval(atob('{BLOB}'));\n",
        f"const p = '{BLOB}';\neval(Buffer.from(p, 'base64').toString());\n",
        f"const decodedCode = Buffer.from('{BLOB[:100]}', 'base64').toString();\n"
        "new Function('require', decodedCode)(require);\n",
    ],
    ids=["inline-literal", "constant-literal", "literal-decoded-then-executed"],
)
def test_text_only_scan_keeps_a_decoded_literal(source) -> None:
    hits = _text_hits(source)

    assert hits
    assert not hits[0].lowered


TEXT_RUNTIME_KEPT = {
    "argument-decoded-into-eval": (
        "function run(payload) { const code = Buffer.from(payload, 'base64').toString(); "
        "return eval(code); }\n"
    ),
    # By syntax tree, the execution argument is a string, so it does not fire. By text, it is
    # read as a template-interpolated decode.
    "own-script-to-child-node": (
        "const encoded = Buffer.from(script).toString('base64');\n"
        "execSync(`node -e \"eval(Buffer.from('${encoded}','base64').toString())\"`);\n"
    ),
}


@pytest.mark.parametrize("source", list(TEXT_RUNTIME_KEPT.values()), ids=list(TEXT_RUNTIME_KEPT))
def test_text_only_scan_keeps_a_decoded_value_made_at_run_time(source) -> None:
    hits = _text_hits(source)

    assert hits
    assert hits[0].grade is not None
    assert not hits[0].lowered
    assert "the decoded value is built at runtime" in hits[0].grade.description

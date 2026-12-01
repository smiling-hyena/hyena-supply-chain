"""`arguments` of an execution signal describes the file's execution calls, not the first match.

`child-process-spawn` matches `require('child_process')` first, and the argument kind used to
be read at that position only -- a `require` line has no call to inspect, so the value stayed
empty for almost every package. The kind now summarizes every exec-family call in the file:
`dynamic` if any call takes a computed command, `literal` if all are literal, nothing if the
module is loaded but never called.
"""

from __future__ import annotations

import pytest
from hyena_sast.analyzer import NpmFinding, analyze_package_dir

from tests.sast.test_analyzer import write_package


def _finding(tmp_path, source: str, flag: str) -> NpmFinding | None:
    package_dir = write_package(
        tmp_path, scripts={"postinstall": "node setup.js"}, files={"setup.js": source}
    )
    report = analyze_package_dir(package_dir)
    return next((f for f in report.findings if f.flag_id == flag), None)


def test_a_literal_command_after_the_require_line_is_literal(tmp_path) -> None:
    source = "const cp = require('child_process');\ncp.execSync('git --version');\n"
    finding = _finding(tmp_path, source, "child-process-spawn")

    assert finding is not None
    assert finding.line == 1
    assert finding.arguments == "literal"


def test_a_destructured_import_with_a_literal_command_is_literal(tmp_path) -> None:
    source = "const { execSync } = require('child_process');\nexecSync('git --version');\n"
    finding = _finding(tmp_path, source, "child-process-spawn")

    assert finding is not None
    assert finding.arguments == "literal"


def test_a_computed_command_is_dynamic(tmp_path) -> None:
    source = (
        "const cp = require('child_process');\n"
        "const command = process.argv.slice(2).join(' ');\n"
        "cp.exec(command, () => {});\n"
    )
    finding = _finding(tmp_path, source, "child-process-spawn")

    assert finding is not None
    assert finding.arguments == "dynamic"


def test_one_computed_command_among_literal_ones_is_dynamic(tmp_path) -> None:
    source = (
        "const cp = require('child_process');\n"
        "cp.execSync('git status');\n"
        "cp.spawnSync('ls', ['-la']);\n"
        "cp.execSync(process.env.POSTINSTALL_CMD);\n"
    )
    finding = _finding(tmp_path, source, "child-process-spawn")

    assert finding is not None
    assert finding.arguments == "dynamic"


def test_a_module_that_is_loaded_but_never_called_has_no_kind(tmp_path) -> None:
    source = "const cp = require('child_process');\nmodule.exports = { cp };\n"
    finding = _finding(tmp_path, source, "child-process-spawn")

    assert finding is not None
    assert finding.arguments is None


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            "const add = new Function('a', 'b', 'return a + b');\nadd(1, 2);\n",
            "literal",
        ),
        (
            "const body = process.env.SNIPPET;\nconst run = new Function(body);\nrun();\n",
            "dynamic",
        ),
    ],
    ids=["literal-body", "computed-body"],
)
def test_function_constructor_kind_is_unchanged(tmp_path, source, expected) -> None:
    finding = _finding(tmp_path, source, "function-constructor")

    assert finding is not None
    assert finding.arguments == expected


def test_kind_is_read_per_family() -> None:
    from hyena_sast.npm_jsast import execution_argument_kind

    source = (
        "const cp = require('child_process');\n"
        "cp.execSync('pwd');\n"
        "const run = new Function(process.env.SNIPPET);\n"
    )

    assert execution_argument_kind(source, "child_process") == "literal"
    assert execution_argument_kind(source, "function") == "dynamic"
    assert execution_argument_kind("const x = 1;\n", "child_process") is None

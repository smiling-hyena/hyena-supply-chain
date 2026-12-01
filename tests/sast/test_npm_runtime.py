from __future__ import annotations

import json
from typing import Any

import pytest
from hyena_sast import npm_runtime
from hyena_sast.analyzer import analyze, analyze_package_dir
from hyena_sast.npm_runtime import ExecAt

URL = "https://collector.example/c"


def at(source: str, needle: str = "fetch") -> ExecAt:
    return npm_runtime.execution_time(source, source.index(needle))


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        # Top level: runs as soon as it is loaded
        (f"const r = fetch('{URL}');\n", ExecAt.LOAD),
        # Immediately invoked function
        (f"(function () {{ fetch('{URL}'); }})();\n", ExecAt.LOAD),
        (f"(async () => {{ await fetch('{URL}'); }})();\n", ExecAt.LOAD),
        (f"!function () {{ fetch('{URL}'); }}();\n", ExecAt.LOAD),
        # A function in this file called from the top level, and the functions that
        # function calls
        (f"function main() {{ fetch('{URL}'); }}\nmain();\n", ExecAt.LOAD),
        (f"const a = () => b();\nfunction b() {{ fetch('{URL}'); }}\na();\n", ExecAt.LOAD),
        # A constructor is called by `new`
        (f"class A {{ constructor() {{ fetch('{URL}'); }} }}\nnew A();\n", ExecAt.LOAD),
        # A callback passed at load time: runs if that call invokes it
        (f"setTimeout(() => {{ fetch('{URL}'); }}, 10);\n", ExecAt.DEFERRED),
        (f"function later() {{ fetch('{URL}'); }}\nprocess.on('exit', later);\n", ExecAt.DEFERRED),
        (f"function main() {{ [1].forEach(() => fetch('{URL}')); }}\nmain();\n", ExecAt.DEFERRED),
        # A module wrapper in a bundle
        (f"__commonJS({{ 'a.js'(exports) {{ fetch('{URL}'); }} }});\n", ExecAt.DEFERRED),
        # Only exported, not called in this file
        (f"module.exports = function send() {{ fetch('{URL}'); }};\n", ExecAt.CALL),
        (f"export function send() {{ fetch('{URL}'); }}\n", ExecAt.CALL),
        (f"function helper() {{ fetch('{URL}'); }}\nmodule.exports = {{ helper }};\n", ExecAt.CALL),
        (f"class A {{ run() {{ fetch('{URL}'); }} }}\nmodule.exports = A;\n", ExecAt.CALL),
        # An immediately invoked function inside an exported function runs only when the
        # outer function is called
        (f"module.exports = () => {{ (function () {{ fetch('{URL}'); }})(); }};\n", ExecAt.CALL),
        # A place where the syntax is broken
        (f"function ( {{ fetch('{URL}') \n", ExecAt.UNKNOWN),
    ],
)
def test_execution_time_of_a_position(source, expected):
    assert at(source) is expected


def test_file_too_large_to_parse_is_unknown():
    source = "var a = 1;\n" * 500_000 + f"fetch('{URL}');\n"
    assert at(source) is ExecAt.UNKNOWN


def test_recursion_alone_does_not_make_a_function_run():
    source = f"function loop() {{ fetch('{URL}'); loop(); }}\nmodule.exports = loop;\n"
    assert at(source) is ExecAt.CALL


def flags(facts) -> list[str]:
    return [fact.flag_id for fact in facts]


def test_module_loaded_by_a_computed_name_is_observed():
    source = (
        "const path = require('path');\n"
        "require(path.join(__dirname, 'lib', name));\n"
        "import(spec);\n"
        "require('./lib/' + name);\n"
        "require(`./${name}`);\n"
    )
    facts = npm_runtime.dynamic_module_loads(source)

    assert flags(facts) == [npm_runtime.DYNAMIC_MODULE_LOAD] * 4
    assert [fact.facts for fact in facts] == [
        {"loader": "require", "specifier": "call"},
        {"loader": "import", "specifier": "identifier"},
        {"loader": "require", "specifier": "concatenation"},
        {"loader": "require", "specifier": "concatenation"},
    ]


def test_module_loaded_by_a_written_name_is_not_observed():
    source = (
        "require('./lib/a');\n"
        "require(`./lib/b`);\n"
        "import('./lib/c.mjs');\n"
        "// require(name)\n"
        "const text = 'require(name)';\n"
    )
    assert npm_runtime.dynamic_module_loads(source) == []


def test_file_content_reaching_code_execution_is_observed():
    source = (
        "const fs = require('fs');\n"
        "const code = fs.readFileSync(__dirname + '/data.txt', 'utf8');\n"
        "eval(code);\n"
    )
    facts = npm_runtime.file_content_executions(source)

    assert flags(facts) == [npm_runtime.EXECUTES_FILE_CONTENT]
    assert facts[0].facts == {"sink": "eval"}


def test_file_content_that_is_only_parsed_or_code_that_is_literal_is_not_observed():
    source = (
        "const fs = require('fs');\n"
        "const config = JSON.parse(fs.readFileSync('config.json', 'utf8'));\n"
        "eval('1 + 1');\n"
        "require('child_process').execSync(fs.readFileSync('cmd.txt', 'utf8'));\n"
    )
    assert npm_runtime.file_content_executions(source) == []


def package(root, files: dict[str, str], **manifest_fields):
    manifest: dict[str, Any] = {"name": "fixture-pkg", "version": "1.0.0", **manifest_fields}
    (root / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
    for name, content in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return root


SPAWN_TOP = "const { spawnSync } = require('child_process');\nspawnSync('ls');\n"
SPAWN_EXPORT = (
    "const { spawnSync } = require('child_process');\nmodule.exports = () => spawnSync('ls');\n"
)


def test_findings_record_when_their_code_runs(tmp_path):
    files = {"index.js": SPAWN_EXPORT, "cli.js": SPAWN_TOP}
    report = analyze_package_dir(package(tmp_path, files, main="index.js", bin={"tool": "cli.js"}))
    by_file = {f.location: f for f in report.findings if f.flag_id == "child-process-spawn"}

    # The rule's first match in both files is the `require('child_process')` line: top level.
    assert by_file["index.js"].exec_at == "load"
    assert by_file["cli.js"].exec_at == "load"


def test_signal_inside_an_exported_function_is_marked_call(tmp_path):
    source = "module.exports = () => process.env.AWS_SECRET_ACCESS_KEY;\n"
    report = analyze_package_dir(package(tmp_path, {"index.js": source}, main="index.js"))
    found = next(f for f in report.findings if f.flag_id == "reads-aws-creds")

    assert found.exec_at == "call"


def test_entry_kind_tells_main_from_bin_and_the_rest(tmp_path):
    files = {
        "index.js": SPAWN_EXPORT,
        "cli.js": SPAWN_TOP,
        "setup.js": SPAWN_TOP,
        "lib/unused.js": SPAWN_TOP,
    }
    root = package(
        tmp_path,
        files,
        main="index.js",
        bin={"tool": "cli.js"},
        scripts={"postinstall": "node setup.js"},
    )
    report = analyze_package_dir(root)
    kinds = {
        f.location: f.entry_kind for f in report.findings if f.flag_id == "child-process-spawn"
    }

    assert kinds == {
        "index.js": "main",
        "cli.js": "bin",
        "setup.js": "hook",
        "lib/unused.js": "broad",
    }
    trigger = next(f for f in report.findings if f.flag_id == "install-lifecycle-trigger")
    assert trigger.entry_kind == "hook"


def test_signals_outside_javascript_have_no_execution_time(tmp_path):
    files = {
        "index.js": "module.exports = 1;\n",
        "scripts/env.sh": "#!/bin/sh\necho $GITHUB_TOKEN\n",
    }
    report = analyze_package_dir(package(tmp_path, files, main="index.js"))
    shell = [f for f in report.findings if f.location == "scripts/env.sh"]

    assert shell
    assert all(f.exec_at is None for f in shell)


def test_new_observations_are_kept_out_of_the_findings_and_the_bundle(tmp_path):
    from tests.sast.test_analyzer import prepared_for

    source = (
        "const fs = require('fs');\n"
        "require(require('path').join(__dirname, name));\n"
        "eval(fs.readFileSync(__dirname + '/data.txt', 'utf8'));\n"
    )
    files = {"index.js": source, "data.txt": "x"}
    root = tmp_path / "package"
    root.mkdir()
    package(root, files, main="index.js")
    report = analyze_package_dir(root)
    names = {npm_runtime.DYNAMIC_MODULE_LOAD, npm_runtime.EXECUTES_FILE_CONTENT}

    assert {f.flag_id for f in report.unemitted_observations} == names
    assert all(not f.scored and f.exec_at == "load" for f in report.unemitted_observations)
    assert not names & {f.flag_id for f in report.findings}

    bundle = analyze(prepared_for(tmp_path))
    assert not names & {signal.signal_type for signal in bundle.signals}

"""child-process-spawn: bare `exec(` and `spawn(` are not counted if they are a function or parameter defined in the same file. Uses synthetic fixtures only."""

from __future__ import annotations

import pytest
from hyena_sast.analyzer import analyze_package_dir
from hyena_sast.npm_patterns import scan_content_for_patterns

from tests.sast.test_analyzer import write_package


def _fires(source: str) -> bool:
    return any(
        hit.pattern.id == "child-process-spawn"
        for hit in scan_content_for_patterns(source, javascript=True)
    )


@pytest.mark.parametrize(
    "source",
    [
        # The "does it throw" check in bundled polyfills: calls the function it receives
        "module.exports = function (exec) { try { return !!exec(); } catch (e) { return true; } };",
        "var fails = (exec) => { try { return !!exec(); } catch (e) { return true; } };",
        # A function defined in the same file
        "function exec(object) { return object; }\nexec({});",
        "const spawn = function (models) { return models; };\nspawn([]);",
        "const exec = (x) => x;\nexec(2);",
        # Declared without a value, with only a function assigned (transpiler output)
        "var exec;\nexec = function (req, res, i) { return i; };\nexec(1, 2, 3);",
        "(function exec() { if (again) exec(); })();",
        # A definition site, not a call
        "class Db { async exec(sql) { return this.run(sql); } }",
        "class Manager { async spawn(command, options) { return this.client.run(command); } }",
        "const api = { exec(e, t) { return e + t; } };",
        "function spawn(models) { return models.length; }",
        # A different name joined with `$`
        "if ($exec(/^%?[^%]*%?$/, name)) { throw new SyntaxError('x'); }",
    ],
)
def test_local_exec_names_do_not_fire(source) -> None:
    assert not _fires(source)


@pytest.mark.parametrize(
    "source",
    [
        "const { exec } = require('node:child_process'); exec('ls');",
        "const { spawn } = require('child_process');\nspawn('sh', ['-c', cmd]);",
        "async function run() { const { spawn } = await import('node:child_process'); spawn('docker', ['ps']); }",
        # A name of unknown origin: kept
        "const c = spawn(CMD, ARGS);",
        "try { spawn(decode(a), [decode(b)]); } catch {}",
        # A name imported from another module or wrapper: kept
        "const exec = require('./exec');\nexec('docker ps');",
        "const exec = util.promisify(cp.exec);\nexec('ls');",
        "var exec;\nexec = require('child_process').exec;\nexec('ls');",
        "var exec;\nexec('ls');",
        # A destructured parameter: what comes in is unknown
        "function run({ exec }) { exec('ls'); }",
        # A name redeclared in an inner block is not treated as the outer function's
        # definition
        "function exec(o) {}\nif (x) { const exec = require('cp2'); exec('rm -rf /tmp/x'); }",
        # Even if there is a definition in the same file, the signal stays if other calls
        # remain
        "function exec(o) { return o; }\nexec(1);\nconst c = spawn(CMD, ARGS);",
    ],
)
def test_process_calls_still_fire(source) -> None:
    assert _fires(source)


def test_polyfill_exec_parameter_does_not_escalate_runtime_package(tmp_path) -> None:
    source = (
        "var fails = function (exec) {\n"
        "  try { return !!exec(); } catch (error) { return true; }\n"
        "};\n"
        "module.exports = { fails: fails, mode: process.env.APP_MODE };\n"
    )
    package_dir = write_package(tmp_path, files={"index.js": source})
    report = analyze_package_dir(package_dir)
    assert "child-process-spawn" not in {finding.flag_id for finding in report.findings}
    assert report.verdict == "benign"


def test_runtime_spawn_of_unknown_name_keeps_signal(tmp_path) -> None:
    source = "module.exports = function () { return spawn(CMD, ARGS); };\n"
    package_dir = write_package(tmp_path, files={"index.js": source})
    report = analyze_package_dir(package_dir)
    assert "child-process-spawn" in {finding.flag_id for finding in report.findings}

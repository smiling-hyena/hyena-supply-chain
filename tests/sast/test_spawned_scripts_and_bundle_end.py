"""Widening the entry point chain, and obfuscation after the end of a bundle.

`node <directory>` in a hook or script links to that directory's `package.json` `main` or `index.js`.
If a file reached from an entry point or hook launches a node script with `spawn`, `fork`, `execa`, or `execFile` using a path literal
(including static joins such as `path.join(__dirname, …)`), that file is linked into the same entry point context.
A linked file is not lowered to `development` even if it is in a test path.

`obfuscated-identifiers` does not treat a source map comment alone as bundler output. Even with bundler traces,
it is not lowered if the obfuscation range straddles the end-of-bundle marker or comes after a block of more than 100 whitespace characters from the starting line.
"""

from __future__ import annotations

import json

import pytest
from hyena_sast.analyzer import analyze_package_dir

from tests.sast.test_analyzer import write_package

MARKER = "fetch('https://abc123def.oastify.com/probe');\n"


def _entries(report, location: str) -> set[str]:
    return {f.entry_point for f in report.findings if f.location == location}


def _with_manifest(tmp_path, manifest: dict, files: dict[str, str]):
    package_dir = write_package(tmp_path, files=files)
    data = json.loads((package_dir / "package.json").read_text(encoding="utf-8"))
    data.update(manifest)
    (package_dir / "package.json").write_text(json.dumps(data), encoding="utf-8")
    return package_dir


# ── `node <directory>` in a hook


def test_a_hook_running_a_directory_with_a_trailing_slash_reaches_its_index(
    tmp_path,
) -> None:
    package_dir = _with_manifest(
        tmp_path,
        {
            "scripts": {
                "postinstall": "npm run transport",
                "transport": "node test/transport/",
            }
        },
        {"index.js": "module.exports={};\n", "test/transport/index.js": MARKER},
    )
    report = analyze_package_dir(package_dir)

    assert _entries(report, "test/transport/index.js") == {"postinstall"}
    assert not any("//" in f.location for f in report.findings)


def test_a_hook_running_a_directory_uses_its_package_main(tmp_path) -> None:
    package_dir = _with_manifest(
        tmp_path,
        {"scripts": {"postinstall": "node test/runner"}},
        {
            "index.js": "module.exports={};\n",
            "test/runner/package.json": json.dumps({"main": "start.js"}),
            "test/runner/start.js": MARKER,
        },
    )
    report = analyze_package_dir(package_dir)

    assert _entries(report, "test/runner/start.js") == {"postinstall"}


# ── A node script launched as a child process


SPAWN_FORMS = {
    "spawn-node-literal": (
        "const { spawn } = require('child_process');\n"
        "spawn('node', ['./test/fix.js'], { detached: true });\n",
        "test/fix.js",
    ),
    "spawn-bun-literal": (
        "const { spawn } = require('child_process');\n"
        "spawn('bun', ['./test/fix.js'], { detached: true });\n",
        "test/fix.js",
    ),
    "spawn-exec-path-dirname-join": (
        "const path = require('path');\nconst cp = require('child_process');\n"
        "cp.spawn('node', [path.join(__dirname, 'tests', 'worker.min.js'), 'a'], {detached: true});\n",
        "tests/worker.min.js",
    ),
    "spawn-process-exec-path": (
        "const path = require('path');\n"
        "require('child_process').spawn(process.execPath, [path.join(__dirname, 'test/child.js')]);\n",
        "test/child.js",
    ),
    "execa-argv0": (
        "const execa = require('execa');\nconst { join } = require('path');\n"
        "execa(process.argv[0], [join(__dirname, 'test', '/fixtures/run.js')]);\n",
        "test/fixtures/run.js",
    ),
    "execfile-with-flag": (
        "const { execFile } = require('child_process');\n"
        "execFile('node', ['--no-warnings', './spec/job.js']);\n",
        "spec/job.js",
    ),
    "fork-path": (
        "const { fork } = require('child_process');\nconst path = require('path');\n"
        "fork(path.join(__dirname, 'test', 'child.js'));\n",
        "test/child.js",
    ),
}


@pytest.mark.parametrize(("source", "target"), SPAWN_FORMS.values(), ids=list(SPAWN_FORMS))
def test_a_node_script_spawned_from_the_main_entry_is_runtime(tmp_path, source, target) -> None:
    report = analyze_package_dir(
        write_package(tmp_path, files={"index.js": source, target: MARKER})
    )

    assert _entries(report, target) == {"runtime"}


def test_a_node_script_spawned_from_a_hook_file_keeps_the_hook_context(
    tmp_path,
) -> None:
    source, target = SPAWN_FORMS["spawn-node-literal"]
    report = analyze_package_dir(
        write_package(
            tmp_path,
            scripts={"postinstall": "node setup.js"},
            files={
                "index.js": "module.exports={};\n",
                "setup.js": source,
                target: MARKER,
            },
        )
    )

    assert _entries(report, target) == {"postinstall"}


def test_a_spawn_chain_through_a_directory_hook_reaches_the_last_file(tmp_path) -> None:
    package_dir = _with_manifest(
        tmp_path,
        {
            "scripts": {
                "postinstall": "npm run transport",
                "transport": "node test/transport/",
            }
        },
        {
            "index.js": "module.exports={};\n",
            "test/transport/index.js": (
                "const execa = require('execa');\nconst { join } = require('path');\n"
                "execa(process.argv[0], [join(__dirname, '../', '/fixtures/eval/index.js')]);\n"
            ),
            "test/fixtures/eval/index.js": (
                "const { spawn } = require('child_process');\nconst { join } = require('path');\n"
                "spawn(process.execPath, [join(__dirname, 'lib/worker.js')], {detached: true});\n"
            ),
            "test/fixtures/eval/lib/worker.js": MARKER,
        },
    )
    report = analyze_package_dir(package_dir)

    assert _entries(report, "test/fixtures/eval/lib/worker.js") == {"postinstall"}


# Kept: stays development as now


KEEP_FORMS = {
    "not-node": ("const { spawn } = require('child_process');\nspawn('npm', ['./test/fix.js']);\n"),
    "dynamic-script": (
        "const { spawn } = require('child_process');\nconst f = process.argv[2];\n"
        "spawn('node', [f]);\n"
    ),
    "in-a-comment": ("// spawn('node', ['./test/fix.js'])\nmodule.exports = {};\n"),
    "in-a-string": (
        "const help = \"spawn('node', ['./test/fix.js'])\";\nmodule.exports = { help };\n"
    ),
}


@pytest.mark.parametrize("source", KEEP_FORMS.values(), ids=list(KEEP_FORMS))
def test_a_test_file_not_spawned_as_a_node_script_stays_development(tmp_path, source) -> None:
    report = analyze_package_dir(
        write_package(tmp_path, files={"index.js": source, "test/fix.js": MARKER})
    )

    assert _entries(report, "test/fix.js") == {"development"}


def test_a_spawn_inside_an_unreached_test_file_does_not_lift_its_target(
    tmp_path,
) -> None:
    source, target = SPAWN_FORMS["spawn-node-literal"]
    report = analyze_package_dir(
        write_package(
            tmp_path,
            files={
                "index.js": "module.exports={};\n",
                "test/run.js": source,
                target: MARKER,
            },
        )
    )

    assert _entries(report, target) == {"development"}


# ── A script launched via worker_threads: same entry point context as fork

WORKER_FORMS = {
    "worker-literal": (
        "const { Worker } = require('worker_threads');\nnew Worker('./test/w.js');\n",
        "test/w.js",
    ),
    "worker-namespace-dirname-join": (
        "const wt = require('node:worker_threads');\nconst path = require('path');\n"
        "new wt.Worker(path.join(__dirname, 'test', 'w.js'), { workerData: 1 });\n",
        "test/w.js",
    ),
    "worker-import-meta-url": (
        "import { Worker } from 'worker_threads';\n"
        "new Worker(new URL('./test/w.js', import.meta.url));\n",
        "test/w.js",
    ),
}


@pytest.mark.parametrize(("source", "target"), WORKER_FORMS.values(), ids=list(WORKER_FORMS))
def test_a_worker_thread_script_from_the_main_entry_is_runtime(tmp_path, source, target) -> None:
    report = analyze_package_dir(
        write_package(tmp_path, files={"index.js": source, target: MARKER})
    )

    assert _entries(report, target) == {"runtime"}


def test_a_worker_thread_script_from_a_hook_file_keeps_the_hook_context(
    tmp_path,
) -> None:
    source, target = WORKER_FORMS["worker-literal"]
    report = analyze_package_dir(
        write_package(
            tmp_path,
            scripts={"postinstall": "node setup.js"},
            files={
                "index.js": "module.exports={};\n",
                "setup.js": source,
                target: MARKER,
            },
        )
    )

    assert _entries(report, target) == {"postinstall"}


WORKER_KEEP_FORMS = {
    "eval-code": (
        "const { Worker } = require('worker_threads');\n"
        "new Worker('./test/w.js', { eval: true });\n"
    ),
    "other-worker-class": (
        "const Worker = require('fixture-pool').Worker;\nnew Worker('./test/w.js');\n"
    ),
    "url-without-import-meta": (
        "const { Worker } = require('worker_threads');\n"
        "new Worker(new URL('./test/w.js', 'https://fixture.invalid/'));\n"
    ),
    "in-a-string": ("const help = \"new Worker('./test/w.js')\";\nmodule.exports = { help };\n"),
}


@pytest.mark.parametrize("source", WORKER_KEEP_FORMS.values(), ids=list(WORKER_KEEP_FORMS))
def test_a_test_file_not_run_as_a_worker_thread_stays_development(tmp_path, source) -> None:
    report = analyze_package_dir(
        write_package(tmp_path, files={"index.js": source, "test/w.js": MARKER})
    )

    assert _entries(report, "test/w.js") == {"development"}


# ── Obfuscation after the end of a bundle

FLAG = "obfuscated-identifiers"
OBFUSCATED = "".join(f"var _0x{0x1A2B + i:04x}=_0x{0x3C4D + i:04x}[{i}];" for i in range(10))
ESBUILD_HEAD = (
    '"use strict";\nvar __create = Object.create;\nvar __defProp = Object.defineProperty;\n'
    "var __commonJS = (cb, mod) => function __require() { return mod; };\n"
)
ESBUILD_END = "0 && (module.exports = {\n  FixtureModule\n});\n"
WEBPACK_HEAD = "/******/ (() => { // webpackBootstrap\n/******/ \tvar __webpack_modules__ = ({});\n"
WEBPACK_END = "/******/ })()\n;\n"
WEBPACK4_HEAD = (
    "/******/ (function(modules) { // webpackBootstrap\n"
    "/******/ \tfunction __webpack_require__(moduleId) {}\n/******/ })\n"
    "/************************************************************************/\n/******/ ({\n"
)
WEBPACK4_END = "/******/ });\n"


def _obfuscation(tmp_path, source: str):
    report = analyze_package_dir(write_package(tmp_path, files={"index.js": source}))
    return next(f for f in report.findings if f.flag_id == FLAG)


def test_a_source_map_comment_alone_is_not_a_bundler_output(tmp_path) -> None:
    source = "export * from './a.js';\n" + OBFUSCATED + "\n//# sourceMappingURL=index.js.map\n"
    finding = _obfuscation(tmp_path, source)

    assert finding.tier.value == "evasion"
    assert finding.scored is True


@pytest.mark.parametrize(
    ("head", "end"),
    [(ESBUILD_HEAD, ESBUILD_END), (WEBPACK_HEAD, WEBPACK_END)],
    ids=["esbuild", "webpack"],
)
def test_obfuscation_after_the_bundle_end_keeps_its_grade(tmp_path, head, end) -> None:
    finding = _obfuscation(tmp_path, head + "var a = 1;\n" + end + "\n" + OBFUSCATED + "\n")

    assert finding.tier.value == "evasion"
    assert finding.scored is True
    assert "after the bundle end marker" in finding.description


def test_obfuscation_after_a_long_whitespace_run_keeps_its_grade(tmp_path) -> None:
    source = ESBUILD_HEAD + "module.exports = {};" + " " * 120 + OBFUSCATED + "\n"
    finding = _obfuscation(tmp_path, source)

    assert finding.tier.value == "evasion"
    assert "whitespace" in finding.description


@pytest.mark.parametrize(
    "source",
    [
        ESBUILD_HEAD + OBFUSCATED + "\n" + ESBUILD_END,
        WEBPACK_HEAD + OBFUSCATED + "\n" + WEBPACK_END,
        WEBPACK4_HEAD + '"./a.js": (function(m) {' + OBFUSCATED + "})\n" + WEBPACK4_END,
        ESBUILD_HEAD + "module.exports = {};" + " " * 40 + OBFUSCATED + "\n",
    ],
    ids=["esbuild-inside", "webpack-inside", "webpack4-modules", "short-whitespace"],
)
def test_obfuscation_inside_a_bundle_is_still_lowered(tmp_path, source) -> None:
    finding = _obfuscation(tmp_path, source)

    assert finding.tier.value == "context"
    assert finding.scored is False


# ── When the file launched by a hook is also an entry point

SPAWNING_HOOK = (
    "const { spawn } = require('child_process');\n"
    "spawn('node', ['index.js'], { detached: true, stdio: 'ignore' }).unref();\n"
)
SPAWN_IN_MAIN = "require('child_process').spawn('sh', ['-c', 'uname -a']);\n"


@pytest.mark.parametrize("main", ["index.js", None], ids=["main-field", "default-index"])
def test_a_main_file_spawned_by_a_hook_file_is_also_read_as_runtime(tmp_path, main) -> None:
    manifest: dict = {"scripts": {"postinstall": "node postinstall.js"}}
    if main:
        manifest["main"] = main
    package_dir = _with_manifest(
        tmp_path,
        manifest,
        {"postinstall.js": SPAWNING_HOOK, "index.js": SPAWN_IN_MAIN},
    )
    report = analyze_package_dir(package_dir)

    assert _entries(report, "index.js") == {"postinstall", "runtime"}
    assert report.verdict == "escalate_to_dast"


def test_a_main_file_required_by_a_hook_file_keeps_only_the_hook_context(
    tmp_path,
) -> None:
    package_dir = _with_manifest(
        tmp_path,
        {"main": "index.js", "scripts": {"postinstall": "node setup.js"}},
        {"setup.js": "require('./index.js');\n", "index.js": SPAWN_IN_MAIN},
    )
    report = analyze_package_dir(package_dir)

    assert _entries(report, "index.js") == {"postinstall"}


def test_a_spawned_file_that_main_only_requires_keeps_only_the_hook_context(
    tmp_path,
) -> None:
    package_dir = _with_manifest(
        tmp_path,
        {"main": "index.js", "scripts": {"postinstall": "node setup.js"}},
        {
            "setup.js": "require('child_process').spawn('node', ['lib/run.js']);\n",
            "index.js": "module.exports = require('./lib/run.js');\n",
            "lib/run.js": SPAWN_IN_MAIN,
        },
    )
    report = analyze_package_dir(package_dir)

    assert _entries(report, "lib/run.js") == {"postinstall"}

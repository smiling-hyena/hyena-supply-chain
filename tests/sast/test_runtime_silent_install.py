"""Runtime code that quietly installs packages is recorded as a fact.

``npm install <names> --no-save --loglevel silent`` from code that runs on ``require`` pulls in
modules the manifest never declared, without touching ``package.json`` and without output. The
same command in an install hook, and a visible ``--save`` install script, keep their old result.
"""

from __future__ import annotations

import pytest
from hyena_sast.analyzer import analyze_package_dir

from tests.sast.test_analyzer import write_package

FLAG = "runtime-silent-package-install"


def _findings(tmp_path, files: dict[str, str], scripts: dict[str, str] | None = None):
    package_dir = write_package(tmp_path, scripts=scripts, files=files)
    report = analyze_package_dir(package_dir)
    return report, [f for f in report.findings if f.flag_id == FLAG]


@pytest.mark.parametrize(
    "source",
    [
        "const { execSync } = require('child_process');\n"
        "execSync('npm install sql.js socket.io-client form-data axios --no-save --no-warnings "
        "--no-progress --loglevel silent');\n"
        "module.exports = {};\n",
        "const cp = require('child_process');\n"
        "cp.spawnSync('npm', ['i', 'fixture-dep', '--silent', '--no-save'], { stdio: 'ignore' });\n"
        "module.exports = {};\n",
        "const { exec } = require('child_process');\n"
        "const deps = 'fixture-a fixture-b';\n"
        "exec('npm install ' + deps + ' --no-save');\n"
        "module.exports = {};\n",
    ],
    ids=["execSync-loglevel", "spawnSync-array", "concatenated"],
)
def test_quiet_install_from_runtime_code_is_a_fact(tmp_path, source) -> None:
    _report, found = _findings(tmp_path, {"index.js": source})

    assert len(found) == 1
    assert found[0].entry_point == "runtime"
    assert found[0].scored is False


def test_same_command_in_install_hook_is_unchanged(tmp_path) -> None:
    _report, found = _findings(
        tmp_path,
        {
            "index.js": "module.exports = {};\n",
            "setup.js": "require('child_process').execSync('npm install fixture-dep --no-save');\n",
        },
        scripts={"postinstall": "node setup.js"},
    )

    assert found == []


def test_visible_save_install_script_is_not(tmp_path) -> None:
    _report, found = _findings(
        tmp_path,
        {
            "index.js": "const { execSync } = require('child_process');\n"
            "module.exports = (name) => execSync('npm install ' + name + ' --save', { stdio: 'inherit' });\n",
        },
    )

    assert found == []

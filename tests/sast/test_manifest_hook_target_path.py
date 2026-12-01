"""`manifest-missing-hook-target` considers the file present only when there is a resolved relative path.

A file with the same name in another directory does not mean the hook target exists. The hook scope stays
preinstall, install, and postinstall: for a registry tarball install, npm does not run the prepare family.
"""

from __future__ import annotations

import pytest
from hyena_sast.analyzer import analyze_package_dir
from hyena_sast.npm_manifest import missing_hook_targets

from tests.sast.test_analyzer import write_package


def test_a_same_named_file_in_another_directory_does_not_satisfy_the_target(tmp_path) -> None:
    package_dir = write_package(
        tmp_path,
        scripts={"postinstall": "node setup.js"},
        files={"lib/setup.js": "module.exports = 1;\n"},
    )
    report = analyze_package_dir(package_dir)

    assert report.missing_hook_target is True
    assert "manifest-missing-hook-target" in {f.flag_id for f in report.findings}


@pytest.mark.parametrize(
    "command", ["node scripts/setup.js", "node ./scripts/setup.js", "./scripts/setup.js"]
)
def test_the_resolved_relative_path_satisfies_the_target(tmp_path, command) -> None:
    package_dir = write_package(
        tmp_path,
        scripts={"install": command},
        files={"scripts/setup.js": "module.exports = 1;\n"},
    )

    assert analyze_package_dir(package_dir).missing_hook_target is False


def test_a_dot_segment_is_resolved_before_comparing() -> None:
    scripts = {"scripts": {"install": "node ./a/../b.js"}}
    assert missing_hook_targets(scripts, {"b.js"}) == []
    assert missing_hook_targets(scripts, {"a/b.js"}) == [("install", "./a/../b.js")]


def test_a_hidden_directory_prefix_is_kept() -> None:
    scripts = {"scripts": {"install": "node .hooks/run.js"}}
    assert missing_hook_targets(scripts, {".hooks/run.js"}) == []
    assert missing_hook_targets(scripts, {"hooks/run.js"}) == [("install", ".hooks/run.js")]


@pytest.mark.parametrize("hook", ["prepare", "preprepare", "postprepare", "prepublish", "prepack"])
def test_hooks_npm_does_not_run_for_a_registry_tarball_are_not_checked(hook) -> None:
    assert missing_hook_targets({"scripts": {hook: "node absent.js"}}, set()) == []


def test_absolute_and_parent_paths_are_not_package_files() -> None:
    for command in ("node /opt/tool.js", "node ../tool.js"):
        assert missing_hook_targets({"scripts": {"install": command}}, set()) == []


@pytest.mark.parametrize(
    ("command", "files", "missing"),
    [
        # node runs any file it is given: a hidden payload in a .md file counts.
        ("node lib/README.md", {"index.js": "1;\n"}, True),
        ("node lib/README.md", {"lib/README.md": "1;\n"}, False),
        # node . / node lib / node setup resolve like require.
        ("node .", {"index.js": "1;\n"}, False),
        ("node lib", {"lib/index.js": "1;\n"}, False),
        ("node setup", {"setup.js": "1;\n"}, False),
        ("node setup", {"other.js": "1;\n"}, True),
    ],
)
def test_node_hook_targets_of_any_suffix(tmp_path, command, files, missing) -> None:
    package_dir = write_package(tmp_path, scripts={"postinstall": command}, files=files)

    assert analyze_package_dir(package_dir).missing_hook_target is missing

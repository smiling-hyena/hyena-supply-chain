"""Manifest facts about where a dependency's code comes from.

A git dependency without a commit pin installs whatever the repository holds at install time,
and its code is never in the tarball. Three shapes are recorded as facts (``scored=False``):
an unpinned git dependency, a dependency keyed by the package's own name that points outside
the registry, and a well-known dependency name pointing at a different account than the
original project. A registry range, a git dependency pinned to a full commit hash, and the
original account stay out.
"""

from __future__ import annotations

import json

import pytest
from hyena_sast.analyzer import analyze_package_dir

UNPINNED = "dependency-git-unpinned"
SELF_NAME = "dependency-self-name-nonregistry"
OTHER_OWNER = "dependency-known-name-other-owner"
NEW_FLAGS = {UNPINNED, SELF_NAME, OTHER_OWNER}
COMMIT = "0123456789abcdef0123456789abcdef01234567"


def _findings(tmp_path, dependencies: dict[str, str], name: str = "fixture-pkg"):
    package_dir = tmp_path / "package"
    package_dir.mkdir()
    manifest = {"name": name, "version": "1.0.0", "dependencies": dependencies}
    (package_dir / "package.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    (package_dir / "index.js").write_text("module.exports = {};\n", encoding="utf-8")
    report = analyze_package_dir(package_dir)
    return report, [f for f in report.findings if f.flag_id in NEW_FLAGS]


@pytest.mark.parametrize(
    "spec",
    [
        "github:fixture-owner/fixture-repo",
        "git+https://github.com/fixture-owner/fixture-repo.git",
        "fixture-owner/fixture-repo",
        "github:fixture-owner/fixture-repo#main",
        "git+https://github.com/fixture-owner/fixture-repo.git#v1.0.0",
    ],
    ids=["github-shorthand", "git-https", "owner-repo", "branch", "tag"],
)
def test_unpinned_git_dependency_is_a_fact(tmp_path, spec) -> None:
    _report, found = _findings(tmp_path, {"fixture-lib": spec})

    hits = [f for f in found if f.flag_id == UNPINNED]
    assert len(hits) == 1
    assert hits[0].scored is False
    assert hits[0].tier.value == "context"
    assert hits[0].location == "package.json"


def test_dependency_keyed_by_own_name_pointing_at_git_is_a_fact(tmp_path) -> None:
    _report, found = _findings(
        tmp_path,
        {"fixture-self": "github:fixture-owner/fixture-self"},
        name="fixture-self",
    )

    assert {f.flag_id for f in found} == {UNPINNED, SELF_NAME}
    assert all(f.scored is False for f in found)


def test_well_known_name_pointing_at_another_account_is_a_fact(tmp_path) -> None:
    _report, found = _findings(tmp_path, {"libsignal": "github:fixture-other/fixture-libsignal"})

    assert {f.flag_id for f in found} == {UNPINNED, OTHER_OWNER}
    assert all(f.scored is False for f in found)


@pytest.mark.parametrize(
    ("dependencies", "name"),
    [
        ({"fixture-lib": f"github:fixture-owner/fixture-repo#{COMMIT}"}, "fixture-pkg"),
        (
            {"fixture-lib": f"git+https://github.com/fixture-owner/fixture-repo.git#{COMMIT}"},
            "fixture-pkg",
        ),
        ({"fixture-lib": "^1.2.3", "other-lib": "latest"}, "fixture-pkg"),
        ({"fixture-self": "^1.0.0"}, "fixture-self"),
        (
            {"libsignal": f"github:WhiskeySockets/libsignal-node#{COMMIT}"},
            "fixture-pkg",
        ),
        (
            {"fixture-lib": "file:../fixture-lib", "alias": "npm:fixture-lib@^1.0.0"},
            "fixture-pkg",
        ),
    ],
    ids=[
        "pinned-shorthand",
        "pinned-git-https",
        "registry",
        "self-registry",
        "original-owner",
        "local-and-alias",
    ],
)
def test_registry_and_pinned_dependencies_are_not(tmp_path, dependencies, name) -> None:
    _report, found = _findings(tmp_path, dependencies, name=name)

    assert found == []


def test_facts_do_not_change_the_verdict(tmp_path) -> None:
    report, found = _findings(
        tmp_path,
        {
            "fixture-self": "github:fixture-owner/fixture-self",
            "libsignal": "github:x/y",
        },
        name="fixture-self",
    )

    assert found
    assert report.verdict == "benign"

"""Every file Linux executes or parses has to be checked out with LF.

A script whose shebang line ends in CR fails as if the interpreter were missing:
`bash\\r` and `python3\\r` are on no PATH. A launcher script
shipped to a remote host with CRLF can stop the whole pipeline until the file is
normalised by hand.

`.gitattributes` fixes the checkout, and this test is what keeps a new file from being
added without one. It asks git, not a reimplementation of git's pattern matching: what
matters is the attribute this repository's git actually applies.

The scripts that carry files to a remote host each normalise on the way out. That is a
second line of defence, not a substitute -- anything that copies a file without going through them
carries the CRLF along, which is how such a failure happens.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]

pytestmark = pytest.mark.skipif(
    shutil.which("git") is None or not (REPOSITORY_ROOT / ".git").exists(),
    reason="reads the repository's own git attributes",
)

# Binary and generated files: git reports no text attribute for them and none is wanted.
_NOT_TEXT = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".pdf",
    ".gz",
    ".tgz",
    ".zip",
    ".whl",
    ".o",
    ".so",
}


def _tracked() -> list[str]:
    listed = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=REPOSITORY_ROOT,
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    )
    return [name for name in listed.stdout.split("\0") if name]


def _eol_attributes(paths: list[str]) -> dict[str, str]:
    """``git check-attr eol`` for each path, as git itself resolves it."""

    result = subprocess.run(
        ["git", "check-attr", "--stdin", "-z", "eol"],
        cwd=REPOSITORY_ROOT,
        input="\0".join(paths),
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    )
    fields = [field for field in result.stdout.split("\0") if field != ""]
    return {fields[i]: fields[i + 2] for i in range(0, len(fields) - 2, 3)}


def _has_a_shebang(path: Path) -> bool:
    if path.suffix.lower() in _NOT_TEXT:
        return False
    try:
        with path.open("rb") as handle:
            return handle.read(2) == b"#!"
    except OSError:
        return False


def test_every_extensionless_tracked_file_is_pinned_to_lf() -> None:
    """A name with no extension is what no ``*.ext`` rule can reach.

    Such files have been CRLF in the checkout, some of them shebang
    scripts (`infra/runpod/hyena-iap-proxy`, `modules/dast/runtime/PyPI/dast`).
    """

    extensionless = [name for name in _tracked() if "." not in Path(name).name]
    assert extensionless, "expected the repository to track files with no extension"

    attributes = _eol_attributes(extensionless)
    unpinned = sorted(name for name in extensionless if attributes.get(name) != "lf")

    assert not unpinned, (
        "these are checked out with the platform's line endings; add them to "
        f".gitattributes with `text eol=lf`: {unpinned}"
    )


def test_a_script_run_by_its_shebang_on_the_vm_is_pinned_to_lf() -> None:
    """Only the runtimes and the infrastructure: those are the files Linux executes.

    The evaluation scripts are run as `python <file>` on this host, where the shebang is
    never read, so they are left out rather than pinned for the sake of symmetry.
    """

    roots = ("infra/", "modules/dast/runtime/", "scripts/")
    shebangs = [
        name
        for name in _tracked()
        if name.startswith(roots) and _has_a_shebang(REPOSITORY_ROOT / name)
    ]
    assert shebangs, "expected shebang scripts under the runtime and infra trees"

    attributes = _eol_attributes(shebangs)
    unpinned = sorted(
        name
        for name in shebangs
        if attributes.get(name) != "lf" and not name.endswith((".py", ".js"))
    )

    assert not unpinned, (
        "a shebang line ending in CR makes the interpreter look unfindable; add these "
        f"to .gitattributes with `text eol=lf`: {unpinned}"
    )


def test_the_build_files_docker_and_make_read_are_pinned_to_lf() -> None:
    """Docker hands a RUN line to a shell and make hands a recipe line to sh, so a
    trailing CR becomes part of the command.
    """

    build_files = [name for name in _tracked() if Path(name).name in {"Dockerfile", "Makefile"}]
    assert build_files, "expected Dockerfiles and Makefiles"

    attributes = _eol_attributes(build_files)
    unpinned = sorted(name for name in build_files if attributes.get(name) != "lf")

    assert not unpinned, f"add to .gitattributes with `text eol=lf`: {unpinned}"

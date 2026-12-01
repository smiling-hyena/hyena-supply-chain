"""Which `setup.py` files are a distribution's build script, and which are ordinary modules.

A file is named `setup.py` for two unrelated reasons. At a distribution root it is what pip
runs to build the package. Inside a Python package it is just a module -- a CLI's `setup` command is
implemented in `pkg/cli/commands/setup.py`, and many agent CLIs have the same shape.
Treating the second kind as build code turns a command the user runs by hand into
"code the build runs" (a package could be wrongly flagged that way).

A `setup.py` counts as a module when its directory is a package (it has `__init__.py`) and
is not a distribution root (no `PKG-INFO`, `pyproject.toml` or `setup.cfg` beside it). Some
layouts put `__init__.py` at the root next to the real build script -- OVOS skills do -- and
the metadata file keeps those as build scripts.

A `setup.py` below a distribution root is not the build script either, package or not. pip
builds from the root -- the directory holding `PKG-INFO`, `pyproject.toml` or `setup.cfg` --
and runs only the `setup.py` there. A scanner for hidden payloads
ships inert detection samples such as `samples/exec-sample/setup.py`; with no
root `setup.py` of its own, the shallowest sample must not be taken as the build script,
or its decode-and-exec shape would implicate the package. A nested `setup.py` with
its own metadata beside it is a root in turn (a monorepo sdist), and an archive with no
metadata anywhere keeps the old rule, since nothing then says where the root is.
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import PurePosixPath

_DISTRIBUTION_ROOT_MARKERS = ("PKG-INFO", "pyproject.toml", "setup.cfg")


def packaged_setup_modules(files: Iterable[str]) -> frozenset[str]:
    """`setup.py` paths among ``files`` that are not a distribution's build script.

    Those inside a package, and those below a distribution root without metadata of their own.
    """

    paths = [path.removeprefix("./") for path in files]
    present = set(paths)
    roots = {
        PurePosixPath(path).parent
        for path in paths
        if PurePosixPath(path).name in _DISTRIBUTION_ROOT_MARKERS
    }
    top_depth = min((len(root.parts) for root in roots), default=None)
    modules: set[str] = set()
    for path in paths:
        pure = PurePosixPath(path)
        if pure.name.lower() != "setup.py":
            continue
        parent = pure.parent

        def beside(name: str, parent: PurePosixPath = parent) -> bool:
            return (parent / name).as_posix() in present

        if any(beside(m) for m in _DISTRIBUTION_ROOT_MARKERS):
            continue
        in_a_package = beside("__init__.py")
        below_a_root = top_depth is not None and len(parent.parts) > top_depth
        if in_a_package or below_a_root:
            modules.add(path)
    return frozenset(modules)

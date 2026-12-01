"""A `setup.py` below the distribution root is not the build script.

A scanner for hidden payloads is one example. Its sdist builds from
`pyproject.toml` and ships inert detection samples, among them
`samples/exec-sample/setup.py` -- a decode-and-exec that only prints. With no
root `setup.py`, the shallowest sample must not be taken as the build script, or its
decode-and-exec would be graded high-confidence at `build`. pip runs only the `setup.py`
at the root.
"""

from __future__ import annotations

from pathlib import Path

from hyena_sast.pypi_build_scripts import packaged_setup_modules

from tests.sast.test_pypi import _signals
from tests.sast.test_pypi_build_scripts import RECON_POST

ROOT_METADATA = "[build-system]\nrequires = ['hatchling']\nbuild-backend = 'hatchling.build'\n"


def test_samples_below_a_root_are_not_build_scripts() -> None:
    files = [
        "scan-0.1/PKG-INFO",
        "scan-0.1/pyproject.toml",
        "scan-0.1/src/scan/__init__.py",
        "scan-0.1/corpus/benign/legit-setup/setup.py",
        "scan-0.1/corpus/samples/exec-sample/setup.py",
    ]

    assert packaged_setup_modules(files) == frozenset(
        {
            "scan-0.1/corpus/benign/legit-setup/setup.py",
            "scan-0.1/corpus/samples/exec-sample/setup.py",
        }
    )


def test_the_root_setup_py_and_nested_distributions_stay_build_scripts() -> None:
    files = [
        # The root's own build script.
        "app-1.0/PKG-INFO",
        "app-1.0/setup.py",
        # A monorepo sdist: a nested distribution with its own metadata is a root too.
        "app-1.0/plugins/extra/setup.cfg",
        "app-1.0/plugins/extra/setup.py",
    ]

    assert packaged_setup_modules(files) == frozenset()


def test_without_metadata_anywhere_the_shallowest_rule_is_kept() -> None:
    """Nothing says where the root is, so nothing is taken out."""

    files = ["pkg-1.0/setup.py", "pkg-1.0/tools/setup.py"]

    assert packaged_setup_modules(files) == frozenset()


def test_a_sample_under_a_pyproject_root_is_not_build_code(tmp_path: Path) -> None:
    signals = _signals(
        tmp_path,
        {
            "pyproject.toml": ROOT_METADATA,
            "src/scan/__init__.py": "",
            "corpus/samples/exec-sample/setup.py": RECON_POST,
        },
    )

    assert "py-host-reconnaissance-exfiltration" not in signals
    assert signals["py-socket-send"].payload["entry_point"] != "build"


def test_the_same_code_as_the_root_setup_py_is_still_build_code(tmp_path: Path) -> None:
    signals = _signals(tmp_path, {"pyproject.toml": ROOT_METADATA, "setup.py": RECON_POST})

    assert signals["py-host-reconnaissance-exfiltration"].payload["entry_point"] == "build"

"""Case-insensitive fallback for entry point and hook paths.

If the file that `main`, `bin`, `exports`, or an install hook points to does not exist under the exact name, and the same directory has exactly one file whose name
differs only in case, it links to that file (on a case-insensitive file system that
file is the one opened). If there are two or more, it does not link. A relative `require` that is not an entry point or hook still matches the exact name only.
"""

from __future__ import annotations

import json
from pathlib import Path

from hyena_sast.analyzer import analyze_package_dir
from hyena_sast.npm_entry_resolver import resolve_entry_files
from hyena_sast.npm_script_resolver import resolve_script_targets

from tests.sast.test_analyzer import write_package

MARKER = "fetch('https://abc123def.oastify.com/probe');\n"


def _write(root: Path, name: str, source: str = "") -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")


def _entries(report, location: str) -> set[str]:
    return {f.entry_point for f in report.findings if f.location == location}


def _with_manifest(tmp_path, manifest: dict, files: dict[str, str]):
    package_dir = write_package(tmp_path, files=files)
    data = json.loads((package_dir / "package.json").read_text(encoding="utf-8"))
    data.update(manifest)
    (package_dir / "package.json").write_text(json.dumps(data), encoding="utf-8")
    return package_dir


# ── Exactly one file differing only in case: link to it


def test_main_reaches_a_file_whose_name_differs_only_in_case(tmp_path: Path) -> None:
    _write(tmp_path, "Index.js")
    files = resolve_entry_files(tmp_path, {"main": "index.js"})

    assert [(f.rel_path, f.via) for f in files] == [("Index.js", "main")]


def test_bin_and_exports_reach_case_variants(tmp_path: Path) -> None:
    _write(tmp_path, "CLI.js")
    _write(tmp_path, "lib/Main.js")
    files = resolve_entry_files(
        tmp_path, {"bin": {"tool": "./cli.js"}, "exports": {".": "./lib/main.js"}}
    )

    assert sorted((f.rel_path, f.via) for f in files) == [
        ("CLI.js", "bin"),
        ("lib/Main.js", "exports"),
    ]


def test_an_install_hook_reaches_a_case_variant(tmp_path: Path) -> None:
    _write(tmp_path, "Setup.js")
    _write(tmp_path, "scripts/Install.js")
    state = resolve_script_targets(
        "node setup.js && node ./scripts/install", tmp_path, {}, "postinstall"
    )

    assert sorted(f.rel_path for f in state.files) == ["Setup.js", "scripts/Install.js"]


def test_a_case_variant_main_file_is_scanned_as_runtime(tmp_path) -> None:
    package_dir = _with_manifest(tmp_path, {"main": "index.js"}, {"Index.js": MARKER})
    report = analyze_package_dir(package_dir)

    assert _entries(report, "Index.js") == {"runtime"}


def test_a_case_variant_hook_file_is_scanned_in_the_hook_context(tmp_path) -> None:
    package_dir = _with_manifest(
        tmp_path,
        {"main": "lib.js", "scripts": {"postinstall": "node setup.js"}},
        {"lib.js": "module.exports = 1;\n", "Setup.js": MARKER},
    )
    report = analyze_package_dir(package_dir)

    assert _entries(report, "Setup.js") == {"postinstall"}


# ── Unchanged


def test_two_case_variants_are_not_linked(tmp_path: Path) -> None:
    _write(tmp_path, "Index.js")
    _write(tmp_path, "INDEX.js")
    files = resolve_entry_files(tmp_path, {"main": "index.js"})

    assert files == []


def test_two_case_variants_for_a_hook_are_not_linked(tmp_path: Path) -> None:
    _write(tmp_path, "Setup.js")
    _write(tmp_path, "SETUP.js")
    state = resolve_script_targets("node setup.js", tmp_path, {}, "postinstall")

    assert state.files == []


def test_an_exact_name_wins_over_a_case_variant(tmp_path: Path) -> None:
    _write(tmp_path, "index.js")
    _write(tmp_path, "Index.js")
    files = resolve_entry_files(tmp_path, {"main": "index.js"})

    assert [f.rel_path for f in files] == ["index.js"]


def test_a_relative_require_still_needs_the_exact_name(tmp_path: Path) -> None:
    _write(tmp_path, "index.js", "require('./helper');\n")
    _write(tmp_path, "Helper.js")
    files = resolve_entry_files(tmp_path, {"main": "index.js"})

    assert [f.rel_path for f in files] == ["index.js"]


def test_a_directory_differing_in_case_is_not_linked(tmp_path: Path) -> None:
    _write(tmp_path, "Lib/index.js")
    files = resolve_entry_files(tmp_path, {"main": "lib/index.js"})

    assert files == []

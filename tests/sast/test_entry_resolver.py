"""Local module-resolution regressions; fixture source is never executed."""

from pathlib import Path
from typing import Any

import pytest
from hyena_sast.npm_entry_resolver import resolve_entry_files


def _write(root: Path, name: str, source: str = "") -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")


@pytest.mark.parametrize(
    ("reference", "filename"),
    [
        ("./helper", "helper"),
        ("./helper.custom", "helper.custom.js"),
        ("./helper.js", "helper.js.js"),
        ("./helper", "helper.js"),
        ("./helper", "helper.mjs"),
        ("./helper", "helper/index.cjs"),
    ],
)
def test_entry_resolves_exact_or_appended_filename(
    tmp_path: Path, reference: str, filename: str
) -> None:
    _write(tmp_path, filename)
    files = resolve_entry_files(tmp_path, {"main": reference})
    assert [file.rel_path for file in files] == [filename]


def test_exact_extensionless_file_precedes_extension_fallback(tmp_path: Path) -> None:
    _write(tmp_path, "helper")
    _write(tmp_path, "helper.js")
    files = resolve_entry_files(tmp_path, {"main": "./helper"})
    assert [file.rel_path for file in files] == ["helper"]


def test_missing_reference_does_not_replace_its_suffix(tmp_path: Path) -> None:
    _write(tmp_path, "helper.js")
    assert resolve_entry_files(tmp_path, {"main": "./helper.missing"}) == []


def test_extensionless_entry_preserves_dependency_reachability(tmp_path: Path) -> None:
    _write(tmp_path, "launcher", "require('./lib/child');")
    _write(tmp_path, "lib/child.js")
    files = resolve_entry_files(tmp_path, {"main": "./launcher"})
    assert [file.rel_path for file in files] == ["launcher", "lib/child.js"]
    assert files[1].via == "main → launcher"


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({}, ["a.js", "b.js", "c.js", "d.js"]),
        ({"depth": 1}, ["a.js", "b.js", "c.js"]),
        ({"max_files": 2}, ["a.js", "b.js"]),
    ],
)
def test_breadth_first_order_limits_and_cycle_deduplication(
    tmp_path: Path, kwargs: dict[str, Any], expected: list[str]
) -> None:
    _write(tmp_path, "a.js", "require('./b'); require('./c');")
    _write(tmp_path, "b.js", "require('./a'); require('./d');")
    _write(tmp_path, "c.js", "require('./d');")
    _write(tmp_path, "d.js")
    files = resolve_entry_files(tmp_path, {"main": "./a.js"}, **kwargs)
    assert [file.rel_path for file in files] == expected


def test_relative_reference_cannot_leave_package_root(tmp_path: Path) -> None:
    root = tmp_path / "package"
    _write(root, "index.js", "require('../outside');")
    _write(tmp_path, "outside.js")
    files = resolve_entry_files(root, {"main": "./index.js"})
    assert [file.rel_path for file in files] == ["index.js"]


def test_invalid_path_reference_does_not_abort_resolution(tmp_path: Path) -> None:
    assert resolve_entry_files(tmp_path, {"main": "./bad\0name"}) == []


def test_symlink_loop_does_not_abort_other_entries(tmp_path: Path) -> None:
    try:
        (tmp_path / "loop").symlink_to("loop")
    except OSError:
        pytest.skip("symlink creation is unavailable on this host")
    _write(tmp_path, "valid.js")
    files = resolve_entry_files(tmp_path, {"main": "./loop", "bin": "./valid.js"})
    assert [file.rel_path for file in files] == ["valid.js"]


def test_bytenode_missing_bytecode_links_to_shipped_source_with_explicit_provenance(tmp_path):
    _write(tmp_path, "index.js", "require('bytenode'); require('./fixture.jsc');")
    _write(tmp_path, "fixture.cjs", "module.exports = 1;")
    files = resolve_entry_files(tmp_path, {"main": "index.js"})
    assert [file.rel_path for file in files] == ["index.js", "fixture.cjs"]
    assert "inferred bytenode source" in files[1].via


@pytest.mark.parametrize(
    "source",
    [
        "const example = 'bytenode'; require('./fixture.jsc');",
        "// require('bytenode');\nrequire('./fixture.jsc');",
        "require('bytenode'); // require('./fixture.jsc');",
        "const require = x => x; require('bytenode'); require('./fixture.jsc');",
    ],
)
def test_bytenode_inference_requires_actual_loader_and_reference(tmp_path, source):
    _write(tmp_path, "index.js", source)
    _write(tmp_path, "fixture.cjs", "module.exports = 1;")
    files = resolve_entry_files(tmp_path, {"main": "index.js"})
    assert [file.rel_path for file in files] == ["index.js"]


def _bytenode_package(root: Path, loader: str) -> None:
    _write(root, "bin/sense.js", "require('../terminal.cjs');\n")
    _write(root, "terminal.cjs", loader)
    _write(root, "terminal.src.cjs", "module.exports = 1;\n")


def test_missing_bytenode_output_follows_its_source(tmp_path: Path) -> None:
    _bytenode_package(tmp_path, "require('bytenode');\nrequire('./terminal.src.jsc');\n")
    files = resolve_entry_files(tmp_path, {"bin": {"sense": "bin/sense.js"}})

    by_path = {file.rel_path: file.via for file in files}
    assert "terminal.src.cjs" in by_path
    assert by_path["terminal.src.cjs"].endswith("(inferred bytenode source)")


def test_jsc_without_bytenode_is_not_guessed(tmp_path: Path) -> None:
    _bytenode_package(tmp_path, "require('./terminal.src.jsc');\n")
    files = resolve_entry_files(tmp_path, {"bin": {"sense": "bin/sense.js"}})

    assert "terminal.src.cjs" not in {file.rel_path for file in files}


def test_existing_jsc_is_resolved_as_is(tmp_path: Path) -> None:
    _bytenode_package(tmp_path, "require('bytenode');\nrequire('./terminal.src.jsc');\n")
    _write(tmp_path, "terminal.src.jsc", "")
    files = resolve_entry_files(tmp_path, {"bin": {"sense": "bin/sense.js"}})

    paths = {file.rel_path for file in files}
    assert "terminal.src.jsc" in paths
    assert "terminal.src.cjs" not in paths

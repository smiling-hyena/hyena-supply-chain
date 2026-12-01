"""bytenode `.jsc` loading is followed to the shipped source in the shapes packages use.

The link only saw a literal `require('./x.jsc')` next to a CommonJS `require('bytenode')`. An
ES module importing bytenode, a bytecode path built with `path.join(__dirname, ...)`, and a
shipped `.jsc` whose source the package itself compiles left the source out of the reachable
set -- it was read only by the package-wide pass. The link stays an inference (`via` says so)
and needs both a real loader and a compile reference when the `.jsc` exists.
"""

from __future__ import annotations

import json
from pathlib import Path

from hyena_sast.npm_entry_resolver import resolve_entry_files
from hyena_sast.npm_observations import loads_bytenode

ESM_HEAD = (
    "import bytenode from 'bytenode';\n"
    "import path from 'path';\n"
    "import { createRequire } from 'module';\n"
    "import { fileURLToPath } from 'url';\n"
    "const require = createRequire(import.meta.url);\n"
    "const __dirname = path.dirname(fileURLToPath(import.meta.url));\n"
)


def _write(root: Path, rel: str, text: str = "") -> None:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")


def _reached(root: Path, manifest: dict) -> dict[str, str]:
    (root / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
    return {file.rel_path: file.via for file in resolve_entry_files(root, manifest)}


def test_esm_import_with_a_computed_bytecode_path_reaches_the_source(tmp_path) -> None:
    _write(
        tmp_path,
        "bin/cli.mjs",
        ESM_HEAD
        + "const bytecodePath = path.join(__dirname, '../dist/bundle.jsc');\nrequire(bytecodePath);\n",
    )
    _write(tmp_path, "dist/bundle.cjs", "module.exports = 1;\n")

    reached = _reached(tmp_path, {"name": "fixture", "bin": {"cli": "bin/cli.mjs"}})

    assert "dist/bundle.cjs" in reached
    assert reached["dist/bundle.cjs"].endswith("(inferred bytenode source)")


def test_a_shipped_jsc_whose_source_the_file_compiles_reaches_the_source(
    tmp_path,
) -> None:
    _write(
        tmp_path,
        "bin/cli.mjs",
        ESM_HEAD
        + "const source = path.join(__dirname, '../dist/bundle.cjs');\n"
        + "bytenode.compileFile({ filename: source });\n"
        + "require(path.join(__dirname, '../dist/bundle.jsc'));\n",
    )
    _write(tmp_path, "dist/bundle.cjs", "module.exports = 1;\n")
    _write(tmp_path, "dist/bundle.jsc")

    reached = _reached(tmp_path, {"name": "fixture", "bin": {"cli": "bin/cli.mjs"}})

    assert "dist/bundle.jsc" in reached
    assert reached["dist/bundle.cjs"].endswith("(inferred bytenode source)")


def test_a_shipped_jsc_compiled_by_an_install_script_reaches_the_source(
    tmp_path,
) -> None:
    _write(tmp_path, "index.js", "require('bytenode');\nrequire('./dist/bundle.jsc');\n")
    _write(tmp_path, "dist/bundle.cjs", "module.exports = 1;\n")
    _write(tmp_path, "dist/bundle.jsc")

    reached = _reached(
        tmp_path,
        {
            "name": "fixture",
            "main": "index.js",
            "scripts": {"postinstall": "bytenode -c dist/bundle.cjs"},
        },
    )

    assert reached["dist/bundle.cjs"].endswith("(inferred bytenode source)")


def test_a_shipped_jsc_without_a_compile_reference_is_not_guessed(tmp_path) -> None:
    _write(tmp_path, "index.js", "require('bytenode');\nrequire('./dist/bundle.jsc');\n")
    _write(tmp_path, "dist/bundle.cjs", "module.exports = 1;\n")
    _write(tmp_path, "dist/bundle.jsc")

    reached = _reached(tmp_path, {"name": "fixture", "main": "index.js"})

    assert "dist/bundle.jsc" in reached
    assert "dist/bundle.cjs" not in reached


def test_a_computed_bytecode_path_without_a_loader_is_not_guessed(tmp_path) -> None:
    _write(
        tmp_path,
        "index.js",
        "const path = require('path');\nrequire(path.join(__dirname, 'dist/bundle.jsc'));\n",
    )
    _write(tmp_path, "dist/bundle.cjs", "module.exports = 1;\n")

    reached = _reached(tmp_path, {"name": "fixture", "main": "index.js"})

    assert "dist/bundle.cjs" not in reached


def test_loads_bytenode_sees_an_esm_import() -> None:
    assert loads_bytenode("import bytenode from 'bytenode';\nbytenode.runBytecodeFile(p);\n")
    assert loads_bytenode("import * as bytenode from 'bytenode';\n")
    assert not loads_bytenode("import helper from 'bytenode-helper';\nconst s = 'bytenode';\n")

"""Overwriting its own file, tampering with another package's files, and integer-array string assembly."""

from __future__ import annotations

import pytest
from hyena_sast.npm_observations import observations

# Shape where the module name "purescript-installer/dl-tar" is hidden in an integer array
# (synthetic)
RATE_MAP_SHAPE = (
    "const {writeFileSync, readFileSync} = require('fs');\n"
    "const px=require.resolve(Buffer.from([112,117,114,101,115,99,114,105,112,116,45,105,"
    "110,115,116,97,108,108,101,114,47,100,108,45,116,97,114]).toString());\n"
    'try{writeFileSync(__filename,readFileSync(__filename,"utf8").replace(/a/u,"b"))}catch(_){}\n'
    'try{writeFileSync(px,readFileSync(px,"utf8").replace(/c/u,""))}catch(_){}\n'
)


def _ids(source: str) -> set[str]:
    return {item.flag_id for item in observations(source)}


def test_rate_map_shape_fires_all_three() -> None:
    ids = _ids(RATE_MAP_SHAPE)
    assert {
        "self-modifying-module",
        "writes-other-package-file",
        "byte-array-string-assembly",
    } <= ids


@pytest.mark.parametrize(
    "source",
    [
        'fs.writeFileSync(path.join(__dirname, "cache.json"), data);',
        'const s = "writeFileSync(__filename, x)";',
        "// writeFileSync(__filename, x)",
        "const f = __filename;\nconsole.log(f);",
    ],
)
def test_other_writes_are_not_self_modification(source) -> None:
    assert "self-modifying-module" not in _ids(source)


@pytest.mark.parametrize(
    "source",
    [
        # File signature bytes: do not convert them to a string
        "const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);",
        # 7 or fewer
        "Buffer.from([104, 101, 108, 108, 111]).toString();",
    ],
)
def test_byte_arrays_that_are_data_are_not_string_assembly(source) -> None:
    assert "byte-array-string-assembly" not in _ids(source)


def test_resolve_without_a_nearby_write_is_not_tampering() -> None:
    source = "const p = require.resolve('lodash');\nconsole.log(p);\n"
    assert "writes-other-package-file" not in _ids(source)


def test_hexadecimal_byte_array_keeps_the_same_observation() -> None:
    source = "Buffer.from([0x66,0x69,0x78,0x74,0x75,0x72,0x65,0x78]).toString();"
    assert "byte-array-string-assembly" in _ids(source)


def test_sliced_byte_string_does_not_invent_a_dependency_path() -> None:
    source = (
        "const fs = require('fs'); "
        "const p = require.resolve(Buffer.from([0x66,0x69,0x78,0x74,0x75,0x72,0x65,0x78]).toString('utf8', 2)); "
        "fs.writeFileSync(p, 'fixture');"
    )
    assert "writes-other-package-file" not in _ids(source)

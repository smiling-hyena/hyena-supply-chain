"""`obfuscated-identifiers` carries the line range of obfuscated identifiers and is lowered for bundler output.

The signal carries the first and last line of the identifiers used for the obfuscation judgment (`line_range`), and the lines of network call
signals found in the same file that fall inside that range (`network_lines_in_range`). Combining the two into a verdict
is done by a later stage. A file with bundler output (webpack runtime, esbuild or rollup helper header)
is a file with dependency code mixed in, so it is left as tier `context`, severity `low`, outside scoring, and the description states
that fact. A file with no bundler traces stays `evasion` and `high`.
"""

from __future__ import annotations

import pytest
from hyena_sast import analyze
from hyena_sast.analyzer import analyze_package_dir

from tests.sast.test_analyzer import prepared_for, write_package

FLAG = "obfuscated-identifiers"
OBFUSCATED = "".join(f"var _0x{0x1A2B + i:04x}=_0x{0x3C4D + i:04x}[{i}];\n" for i in range(10))
FETCH = "fetch('https://api.fixture.invalid/x');\n"
FILLER = "".join(f"function helper{i}(v){{return String(v);}}\n" for i in range(10))
DECODER = (
    "function a0b(){const x=['log','fixture','value'];a0b=function(){return x;};return a0b();}\n"
    "function a0c(a,b){const c=a0b();return a0c=function(d,e){d=d-0x1a4;let f=c[d];return f;},a0c(a,b);}\n"
    "function w5(a,b,c,d){return a0c(b,d);}\n"
)
WRAPPED = (
    "".join(f"var v{i}=w5(0x{5744 + i:x},0x{0x1A4 + i % 3:x},0x3b2a,0x1d1e);" for i in range(30))
    + "\n"
)

BUNDLER_HEADS = {
    "webpack": (
        "/******/ (() => { // webpackBootstrap\n/******/ \tvar __webpack_modules__ = ({});\n",
        "webpack",
    ),
    "esbuild": (
        '"use strict";\nvar __create = Object.create;\nvar __defProp = Object.defineProperty;\n'
        "var __commonJS = (cb, mod) => function __require() { return mod; };\n",
        "esbuild",
    ),
    "rollup": (
        "'use strict';\n\nfunction _interopDefaultLegacy (e) { return e && typeof e === 'object' "
        "&& 'default' in e ? e : { 'default': e }; }\n",
        "rollup",
    ),
}


def _finding(tmp_path, files):
    report = analyze_package_dir(write_package(tmp_path, files=files))
    return next((f for f in report.findings if f.flag_id == FLAG), None)


@pytest.mark.parametrize(("head", "marker"), list(BUNDLER_HEADS.values()), ids=list(BUNDLER_HEADS))
def test_obfuscated_names_in_a_bundler_output_are_lowered(tmp_path, head, marker) -> None:
    finding = _finding(tmp_path, {"index.js": head + OBFUSCATED + FETCH})

    assert finding is not None
    assert finding.tier.value == "context"
    assert finding.severity.value == "low"
    assert finding.scored is False
    assert f"bundler output ({marker})" in finding.description


def test_wrapper_obfuscation_inside_a_webpack_bundle_is_lowered(tmp_path) -> None:
    head = BUNDLER_HEADS["webpack"][0]
    finding = _finding(tmp_path, {"index.js": head + DECODER + WRAPPED + "module.exports={};\n"})

    assert finding is not None
    assert finding.tier.value == "context"


@pytest.mark.parametrize(
    "source",
    [OBFUSCATED + FETCH, DECODER + WRAPPED + "module.exports={};\n"],
    ids=["hex-names", "short-name-wrappers"],
)
def test_obfuscation_without_bundler_marks_keeps_its_grade(tmp_path, source) -> None:
    finding = _finding(tmp_path, {"index.js": source})

    assert finding is not None
    assert finding.tier.value == "evasion"
    assert finding.severity.value == "high"
    assert finding.scored is True


def test_a_bundler_word_inside_a_string_does_not_lower(tmp_path) -> None:
    source = "const note = 'built without webpackBootstrap';\n" + OBFUSCATED + FETCH
    finding = _finding(tmp_path, {"index.js": source})

    assert finding is not None
    assert finding.tier.value == "evasion"


def _payload(tmp_path, source: str):
    write_package(tmp_path, files={"index.js": source})
    result = analyze(prepared_for(tmp_path))
    return next(s.payload for s in result.signals if s.signal_type == FLAG)


def test_the_line_range_of_obfuscated_names_is_in_the_payload(tmp_path) -> None:
    payload = _payload(tmp_path, FILLER + OBFUSCATED + FILLER + FETCH)

    assert payload["line_range"] == [11, 20]
    assert payload["network_lines_in_range"] == []


def test_a_network_call_inside_the_range_is_listed(tmp_path) -> None:
    lines = OBFUSCATED.splitlines(keepends=True)
    source = "".join(lines[:5]) + FETCH + "".join(lines[5:])
    payload = _payload(tmp_path, source)

    assert payload["line_range"] == [1, 11]
    assert payload["network_lines_in_range"] == [6]

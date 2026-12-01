"""`obfuscated-identifiers` also covers obfuscator output that does not use ``_0x`` names.

With short generated names the string-array decoder and its wrappers carry no ``_0x`` prefix:
the code reads ``w5(0x5744,0x1a5,0x3b2a,0x1d1e)`` many times and the decoder shifts its index
(``d=d-0x1a4``). Both together mark the file. Hex arguments alone (colour tables, unicode
ranges) or the index shift alone stay out.
"""

from __future__ import annotations

import pytest
from hyena_sast.analyzer import analyze_package_dir

from tests.sast.test_analyzer import write_package

FLAG = "obfuscated-identifiers"

DECODER = (
    "function a0b(){const x=['log','fixture','value','join','split'];a0b=function(){return x;};return a0b();}\n"
    "function a0c(a,b){const c=a0b();return a0c=function(d,e){d=d-0x1a4;let f=c[d];return f;},a0c(a,b);}\n"
    "function w5(a,b,c,d){return a0c(b-0x0+0x0,d);}\n"
)
WRAPPER_CALLS = (
    "".join(f"var v{i}=w5(0x{5744 + i:x},0x{0x1A4 + i % 5:x},0x3b2a,0x1d1e);" for i in range(30))
    + "\n"
)


def _finding(tmp_path, source: str):
    package_dir = write_package(tmp_path, files={"index.js": source})
    report = analyze_package_dir(package_dir)
    return next((f for f in report.findings if f.flag_id == FLAG), None)


def test_short_name_string_array_wrappers_are_flagged(tmp_path) -> None:
    finding = _finding(tmp_path, DECODER + WRAPPER_CALLS + "module.exports={};\n")

    assert finding is not None
    assert finding.tier.value == "evasion"


@pytest.mark.parametrize(
    "source",
    [
        "".join(f"var c{i}=rgb(0x{i:02x},0x10,0x20);" for i in range(40))
        + "\nfunction rgb(r,g,b){return [r,g,b];}\nmodule.exports={};\n",
        "const set=require('fixture-set');\n"
        + "".join(f"set.addRange(0x{0x41 + i:x},0x{0x5A + i:x});" for i in range(40))
        + "\nmodule.exports=set;\n",
        DECODER + "module.exports={value:w5(0x5744,0x1a4,0x3b2a,0x1d1e)};\n",
    ],
    ids=["hex-colour-table", "unicode-ranges", "decoder-without-many-calls"],
)
def test_hex_arguments_or_index_shift_alone_are_not(tmp_path, source) -> None:
    assert _finding(tmp_path, source) is None

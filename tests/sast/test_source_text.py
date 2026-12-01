"""Encoding and coverage checks over inert source files."""

import codecs

import pytest
from hyena_sast import analyze, analyze_package_dir

from tests.sast.test_analyzer import prepared_for, summary_payload, write_package


@pytest.mark.parametrize(
    "encoding,bom",
    [
        ("utf-8", b""),
        ("utf-16-le", codecs.BOM_UTF16_LE),
        ("utf-16-be", codecs.BOM_UTF16_BE),
        ("utf-32-le", codecs.BOM_UTF32_LE),
    ],
)
def test_unicode_source_and_references_are_scanned(tmp_path, encoding, bom):
    package = write_package(tmp_path, files={"index.js": ""})
    (package / "index.js").write_bytes(bom + "require('./child.js');".encode(encoding))
    (package / "child.js").write_bytes(
        bom + "console.log(process.env.PUBLIC_FIXTURE);".encode(encoding)
    )
    bundle = analyze(prepared_for(tmp_path))
    assert summary_payload(bundle)["meta"]["coverage"]["complete"] is True
    assert summary_payload(bundle)["meta"]["coverage"]["binary_file_count"] == 0
    signal = next(s for s in bundle.signals if s.signal_type == "reads-env-vars")
    assert signal.payload["entry_point"] == "runtime"
    summary = next(s for s in bundle.signals if s.signal_type == "sast-summary")
    assert "process.env" in summary.payload["code_contexts"][0]["excerpt"]


def test_utf16_streaming_keeps_multibyte_boundaries(tmp_path):
    package = write_package(tmp_path, files={"index.js": ""})
    (package / "index.js").write_bytes(
        ("// 睜倀\n" + "console.log(process.env.PUBLIC_FIXTURE);\n").encode("utf-16")
    )
    report = analyze_package_dir(package, max_file_bytes=8, broad_chunk_bytes=7)
    assert "index.js" in report.chunk_scanned_files
    assert not report.skipped and not report.binary_files
    assert any(f.flag_id == "reads-env-vars" for f in report.findings)


@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be"])
def test_bomless_unicode_encoding_agrees_across_all_readers(tmp_path, encoding):
    package = write_package(tmp_path, files={"index.js": ""})
    source = (
        "// "
        + "fixture " * 1024
        + "\n"
        + "// "
        + "漢字" * 6000
        + "\n"
        + "require('./child.js'); console.log(process.env.PUBLIC_FIXTURE);\n"
    )
    (package / "index.js").write_bytes(source.encode(encoding))
    (package / "child.js").write_bytes("module.exports = 1;".encode(encoding))
    report = analyze_package_dir(package)
    assert report.scanned_files == {"index.js", "child.js"}
    assert not report.skipped and not report.binary_files
    bundle = analyze(prepared_for(tmp_path))
    assert summary_payload(bundle)["meta"]["coverage"]["complete"]
    assert any(s.signal_type == "reads-env-vars" for s in bundle.signals)


@pytest.mark.parametrize(
    "raw", [b"\0fixture", codecs.BOM_UTF16_LE + b"a", "\0fixture".encode("utf-16")]
)
def test_unreadable_code_cannot_claim_complete_coverage(tmp_path, raw):
    package = write_package(tmp_path, files={"index.js": ""})
    (package / "index.js").write_bytes(raw)
    bundle = analyze(prepared_for(tmp_path))
    assert summary_payload(bundle)["meta"]["coverage"]["complete"] is False
    assert any(s.signal_type == "sast-scan-skipped" for s in bundle.signals)

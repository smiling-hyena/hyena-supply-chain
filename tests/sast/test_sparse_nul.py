"""A few NUL characters past the 8KiB binary sniff do not make a source file unreadable.

`decode_source` rejected any decoded text that contained a NUL. A JavaScript file with one
stray NUL after its first 8KiB therefore became `read-failed`, and a skipped file keeps the
verdict from settling on benign -- the package escalated over a byte nobody looked at.
Dense NULs still mean binary and the file stays unread, as before.
"""

from __future__ import annotations

import pytest
from hyena_sast.analyzer import analyze_package_dir

from tests.sast.test_analyzer import write_package

# Past the 8KiB sniff window, so `looks_binary` never sees the NUL.
PADDING = ("// " + "x" * 100 + "\n") * 90
TAIL = "const pad = '\0';\nconst home = require('os').homedir();\n"


def _package(tmp_path, source: str):
    package = write_package(tmp_path, files={"index.js": ""})
    (package / "index.js").write_bytes(source.encode("utf-8"))
    return package


def test_a_stray_nul_past_the_sniff_window_keeps_the_file_readable(tmp_path) -> None:
    report = analyze_package_dir(_package(tmp_path, PADDING + TAIL))

    assert "index.js" in report.scanned_files
    assert not report.skipped
    finding = next(f for f in report.findings if f.flag_id == "reads-homedir")
    assert finding.line == 92
    assert report.verdict == "benign"


def test_dense_nul_is_still_unread(tmp_path) -> None:
    report = analyze_package_dir(_package(tmp_path, PADDING + "\0" * 4096 + TAIL))

    assert "index.js" not in report.scanned_files
    assert [entry["path"] for entry in report.skipped] == ["index.js"]
    assert report.skipped[0]["reason"].startswith("read-failed")


def test_streaming_reader_replaces_a_sparse_nul(tmp_path) -> None:
    report = analyze_package_dir(
        _package(tmp_path, PADDING + TAIL), max_file_bytes=64, broad_chunk_bytes=64
    )

    assert "index.js" in report.chunk_scanned_files
    assert not report.skipped
    assert "reads-homedir" in {f.flag_id for f in report.findings}


def test_streaming_reader_still_rejects_dense_nul(tmp_path) -> None:
    report = analyze_package_dir(
        _package(tmp_path, PADDING + "\0" * 2048 + TAIL),
        max_file_bytes=64,
        broad_chunk_bytes=64,
    )

    assert "index.js" not in report.chunk_scanned_files
    assert any(
        entry["path"] == "index.js" and entry["reason"].startswith("read-failed")
        for entry in report.skipped
    )


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("abc", "abc"),
        ("x" * 1000 + "\0" + "y", "x" * 1000 + " " + "y"),
        ("x" * 255 + "\0", "x" * 255 + " "),
    ],
    ids=["no-nul", "one-in-a-thousand", "one-in-256"],
)
def test_sparse_nul_is_replaced_with_a_same_width_character(text, expected) -> None:
    from hyena_sast.source_text import replace_sparse_nul

    assert replace_sparse_nul(text) == expected


@pytest.mark.parametrize(
    "text",
    ["\0fixture", "a\0" * 300, "x" * 254 + "\0", "\0" * 64],
    ids=["tiny-file", "every-other", "one-in-255", "all-nul"],
)
def test_dense_nul_is_rejected(text) -> None:
    from hyena_sast.source_text import replace_sparse_nul

    with pytest.raises(UnicodeError):
        replace_sparse_nul(text)

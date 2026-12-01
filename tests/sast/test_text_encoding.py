"""Do not skip source stored as UTF-16 as if it were binary."""

from __future__ import annotations

import pytest
from hyena_sast import analyzer as A
from hyena_sast.analyzer import analyze

from tests.sast.test_analyzer import prepared_for, summary_payload, write_package

SOURCE = 'const t = fs.readFileSync(process.env.HOME + "/.npmrc", "utf8");\n'


def _write_hook_package(tmp_path, data: bytes):
    root = write_package(tmp_path, scripts={"postinstall": "node setup.js"})
    (root / "setup.js").write_bytes(data)
    return root


@pytest.mark.parametrize(
    "data",
    [
        b"\xff\xfe" + SOURCE.encode("utf-16-le"),
        b"\xfe\xff" + SOURCE.encode("utf-16-be"),
        SOURCE.encode("utf-16-le"),
        SOURCE.encode("utf-16-be"),
    ],
    ids=["le-bom", "be-bom", "le", "be"],
)
def test_utf16_source_is_scanned(tmp_path, data) -> None:
    root = _write_hook_package(tmp_path, data)
    report = A.analyze_package_dir(root)

    assert "setup.js" not in report.binary_files
    assert "setup.js" in report.scanned_files
    assert "reads-npmrc" in {f.flag_id for f in report.findings}


def test_binary_with_text_extension_makes_coverage_incomplete(tmp_path) -> None:
    root = _write_hook_package(tmp_path, bytes(range(256)) * 8)
    report = A.analyze_package_dir(root)

    assert "setup.js" in report.binary_files
    assert "setup.js" in report.text_extension_binary_files
    # Not used as grounds for the verdict (`skipped`)
    assert not report.skipped

    coverage = summary_payload(analyze(prepared_for(root.parent)))["meta"]["coverage"]
    assert coverage["text_extension_binary_file_count"] == 1
    assert coverage["complete"] is False


@pytest.mark.parametrize(
    "head",
    [
        bytes(range(256)),
        b"\x89PNG\r\n\x1a\n" + b"\x00" * 64,
        b"\x00" * 64,
        "崸榐柴".encode() * 8,
    ],
    ids=["all-bytes", "png", "all-nul", "utf8-multibyte"],
)
def test_non_utf16_bytes_are_not_taken_as_utf16(head) -> None:
    assert A._utf16_encoding(head) is None


def test_utf8_source_with_many_non_ascii_characters_is_scanned(tmp_path) -> None:
    comment = "// " + "設定ファイルを読み込みます。" * 40 + "\n"
    root = _write_hook_package(tmp_path, (comment + SOURCE).encode("utf-8"))
    report = A.analyze_package_dir(root)

    assert "setup.js" not in report.binary_files
    assert "reads-npmrc" in {f.flag_id for f in report.findings}


def test_utf8_character_cut_at_the_sniff_boundary_is_text(tmp_path) -> None:
    body = ("// " + "一" * 5000 + "\n" + SOURCE).encode("utf-8")
    assert len(body) > A._BINARY_SNIFF_BYTES
    path = tmp_path / "x.js"
    path.write_bytes(body)
    assert not A.looks_binary(path)


@pytest.mark.parametrize(
    "data",
    [bytes(range(1, 256)) * 8, b"\x01\x02\x03\x04\x05\x06\x07\x0e\x0f" * 200],
    ids=["invalid-utf8", "ascii-control"],
)
def test_binary_without_nul_is_still_binary(tmp_path, data) -> None:
    path = tmp_path / "x.js"
    path.write_bytes(data)
    assert A.looks_binary(path)

"""A path repeated with the same bytes is not a shadowing trick.

Nearly all duplicate-path refusals were byte-identical pairs, each package dropped
unanalysed -- a build tool appending a file twice. Two identical entries cannot show a scanner one
thing and an
installer another, so the second is skipped; a repeat with different bytes, or one that
is not a regular file on both sides, is still refused.
"""

from __future__ import annotations

import io
import tarfile
import warnings
import zipfile
from pathlib import Path

import pytest
from hyena_preparer import ArchiveRejected, prepare_artifact

from tests.preparer.test_prepare import _manifest, _store


def _tar(path: Path, *entries: tuple[str, bytes]) -> Path:
    with tarfile.open(path, "w") as handle:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            handle.addfile(info, io.BytesIO(data))
    return path


def test_the_same_file_twice_in_a_tar_is_extracted_once(tmp_path: Path) -> None:
    archive = _tar(
        tmp_path / "twice.tar",
        ("package/README.md", b"# readme\n"),
        ("package/index.js", b"module.exports = 1;\n"),
        ("package/README.md", b"# readme\n"),
    )

    result = prepare_artifact(_manifest(archive), tmp_path / "prepared", store=_store(archive))

    assert {entry.path for entry in result.files} == {"package/README.md", "package/index.js"}


def test_the_same_file_twice_in_a_zip_is_extracted_once(tmp_path: Path) -> None:
    archive = tmp_path / "twice.whl"
    # zipfile warns about the repeat it is asked to write; the repeat is the fixture.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(archive, "w") as handle:
            handle.writestr("pkg/__init__.py", "VALUE = 1\n")
            handle.writestr("pkg/__init__.py", "VALUE = 1\n")

    result = prepare_artifact(_manifest(archive), tmp_path / "prepared", store=_store(archive))

    assert {entry.path for entry in result.files} == {"pkg/__init__.py"}


def test_a_repeat_with_different_bytes_is_still_refused(tmp_path: Path) -> None:
    archive = _tar(
        tmp_path / "shadow.tar",
        ("package/index.js", b"module.exports = 1;\n"),
        ("package/index.js", b"require('child_process').exec('id');\n"),
    )

    with pytest.raises(ArchiveRejected, match=r"duplicate archive path: .*\(different content\)"):
        prepare_artifact(_manifest(archive), tmp_path / "prepared", store=_store(archive))


def test_a_case_variant_with_different_bytes_is_still_refused(tmp_path: Path) -> None:
    archive = tmp_path / "case.whl"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("Package/module.py", "VALUE = 1\n")
        handle.writestr("package/MODULE.py", "VALUE = 2\n")

    with pytest.raises(ArchiveRejected, match="duplicate archive path"):
        prepare_artifact(_manifest(archive), tmp_path / "prepared", store=_store(archive))

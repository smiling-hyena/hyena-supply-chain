from __future__ import annotations

import hashlib
import io
import tarfile
import zipfile
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import url2pathname
from uuid import uuid4

import pytest
from hyena_contracts import ArtifactManifest, ArtifactStatus, Ecosystem, PackageRef, StageOutcome
from hyena_pipeline import LocalArtifactStore
from hyena_preparer import (
    PreparationError,
    PreparationLimits,
    adopt_extracted_artifact,
    prepare_artifact,
)


def _store(path: Path) -> LocalArtifactStore:
    return LocalArtifactStore(path.parent / "data" / "artifacts")


def _manifest(path: Path) -> ArtifactManifest:
    contents = path.read_bytes()
    artifact_id = uuid4()
    package = PackageRef(ecosystem=Ecosystem.PYPI, name="safe-fixture", version="1.0.0")
    reference = _store(path).store_stream(
        analysis_id=artifact_id,
        package=package,
        filename=path.name,
        media_type="application/zip",
        chunks=[contents],
    )
    return ArtifactManifest(
        artifact_id=artifact_id,
        source_event_id="fixture:1",
        package=package,
        filename=path.name,
        distribution_type="wheel",
        download_url="https://example.invalid/safe-fixture.whl",
        size_bytes=len(contents),
        sha256=hashlib.sha256(contents).hexdigest(),
        artifact_reference=reference,
        status=ArtifactStatus.AVAILABLE,
    )


def test_preparer_extracts_and_inventories_without_execution(tmp_path: Path) -> None:
    archive = tmp_path / "safe.whl"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("safe_fixture/__init__.py", "VALUE = 1\n")
        handle.writestr("safe_fixture-1.0.dist-info/METADATA", "Name: safe-fixture\n")

    result = prepare_artifact(_manifest(archive), tmp_path / "prepared", store=_store(archive))

    assert {entry.path for entry in result.files} == {
        "safe_fixture-1.0.dist-info/METADATA",
        "safe_fixture/__init__.py",
    }
    python_entry = next(entry for entry in result.files if entry.path.endswith(".py"))
    assert python_entry.language == "python"


def test_preparer_rejects_path_traversal(tmp_path: Path) -> None:
    archive = tmp_path / "traversal.whl"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("../escaped.py", "raise SystemExit\n")

    with pytest.raises(PreparationError, match="unsafe archive path"):
        prepare_artifact(_manifest(archive), tmp_path / "prepared", store=_store(archive))
    assert not (tmp_path / "escaped.py").exists()


def test_preparer_enforces_unpacked_size(tmp_path: Path) -> None:
    archive = tmp_path / "large.whl"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("large.bin", b"x" * 32)

    with pytest.raises(PreparationError, match="maximum unpacked size"):
        prepare_artifact(
            _manifest(archive),
            tmp_path / "prepared",
            store=_store(archive),
            limits=PreparationLimits(max_files=10, max_unpacked_bytes=16),
        )


def test_preparer_enforces_individual_file_size_and_compression_ratio(tmp_path: Path) -> None:
    archive = tmp_path / "bounded.whl"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as handle:
        handle.writestr("large.bin", b"x" * 128)

    with pytest.raises(PreparationError, match="maximum file size"):
        prepare_artifact(
            _manifest(archive),
            tmp_path / "file-limit",
            store=_store(archive),
            limits=PreparationLimits(max_file_bytes=64),
        )
    with pytest.raises(PreparationError, match="compression ratio"):
        prepare_artifact(
            _manifest(archive),
            tmp_path / "ratio-limit",
            store=_store(archive),
            limits=PreparationLimits(max_compression_ratio=2),
        )


def test_preparer_rejects_case_collisions_nested_archives_and_long_paths(tmp_path: Path) -> None:
    collision = tmp_path / "collision.whl"
    with zipfile.ZipFile(collision, "w") as handle:
        handle.writestr("Package/module.py", "VALUE = 1\n")
        handle.writestr("package/MODULE.py", "VALUE = 2\n")
    with pytest.raises(PreparationError, match="duplicate archive path"):
        prepare_artifact(
            _manifest(collision), tmp_path / "collision-output", store=_store(collision)
        )

    nested = tmp_path / "nested.whl"
    with zipfile.ZipFile(nested, "w") as handle:
        handle.writestr("fixtures/inner.zip", b"synthetic nested bytes")
    with pytest.raises(PreparationError, match="nested archives"):
        prepare_artifact(
            _manifest(nested),
            tmp_path / "nested-output",
            store=_store(nested),
            limits=PreparationLimits(reject_nested_archives=True),
        )

    long_path = tmp_path / "long.whl"
    with zipfile.ZipFile(long_path, "w") as handle:
        handle.writestr(f"{'a' * 32}/module.py", "VALUE = 1\n")
    with pytest.raises(PreparationError, match="maximum length"):
        prepare_artifact(
            _manifest(long_path),
            tmp_path / "long-output",
            store=_store(long_path),
            limits=PreparationLimits(max_path_characters=16),
        )


def test_preparer_rejects_manifest_size_mismatch(tmp_path: Path) -> None:
    archive = tmp_path / "size.whl"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("package/module.py", "VALUE = 1\n")
    manifest = _manifest(archive).model_copy(update={"size_bytes": archive.stat().st_size + 1})

    with pytest.raises(PreparationError, match="size does not match"):
        prepare_artifact(manifest, tmp_path / "size-output", store=_store(archive))


def test_preparer_reports_colliding_archive_paths_as_failure(tmp_path: Path) -> None:
    archive = tmp_path / "collide.tar"
    with tarfile.open(archive, "w") as handle:
        for name, data in (("pkg/a", b"x"), ("pkg/a/b", b"y")):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            handle.addfile(info, io.BytesIO(data))

    with pytest.raises(PreparationError, match="cannot extract package archive"):
        prepare_artifact(_manifest(archive), tmp_path / "prepared", store=_store(archive))


def test_preparer_adopts_verified_extraction(tmp_path: Path) -> None:
    data_root = tmp_path / "data"
    archive = data_root / "archives" / "safe.whl"
    archive.parent.mkdir(parents=True)
    archive.write_bytes(b"trusted archive bytes")
    extracted = data_root / "extracted" / "sample"
    source = extracted / "safe_fixture" / "module.py"
    source.parent.mkdir(parents=True)
    source.write_text("VALUE = 1\n", encoding="utf-8")

    result = adopt_extracted_artifact(
        _manifest(archive),
        extracted,
        store=_store(archive),
        data_root=data_root,
        expected_files={"safe_fixture/module.py": source.stat().st_size},
    )

    assert result.outcome is StageOutcome.SUCCEEDED
    assert result.extracted_root == extracted.resolve().as_uri()
    assert [entry.path for entry in result.files] == ["safe_fixture/module.py"]
    assert result.files[0].language == "python"


def test_preparer_adopts_verified_empty_extraction(tmp_path: Path) -> None:
    data_root = tmp_path / "data"
    archive = data_root / "archives" / "empty.whl"
    archive.parent.mkdir(parents=True)
    archive.write_bytes(b"trusted empty archive bytes")
    extracted = data_root / "extracted" / "empty"
    extracted.mkdir(parents=True)

    result = adopt_extracted_artifact(
        _manifest(archive), extracted, store=_store(archive), data_root=data_root, expected_files={}
    )

    assert result.outcome is StageOutcome.SUCCEEDED
    assert result.files == []


def test_preparer_rejects_adopted_inventory_mismatch(tmp_path: Path) -> None:
    data_root = tmp_path / "data"
    archive = data_root / "archives" / "safe.whl"
    archive.parent.mkdir(parents=True)
    archive.write_bytes(b"trusted archive bytes")
    extracted = data_root / "extracted" / "sample"
    extracted.mkdir(parents=True)
    (extracted / "unexpected.py").write_text("VALUE = 1\n", encoding="utf-8")

    with pytest.raises(PreparationError, match="inventory does not match"):
        adopt_extracted_artifact(
            _manifest(archive),
            extracted,
            store=_store(archive),
            data_root=data_root,
            expected_files={},
        )


def test_preparer_rejects_adopted_root_outside_data(tmp_path: Path) -> None:
    data_root = tmp_path / "data"
    archive = data_root / "archives" / "safe.whl"
    archive.parent.mkdir(parents=True)
    archive.write_bytes(b"trusted archive bytes")
    extracted = tmp_path / "outside"
    extracted.mkdir()

    with pytest.raises(PreparationError, match="approved data root"):
        adopt_extracted_artifact(
            _manifest(archive),
            extracted,
            store=_store(archive),
            data_root=data_root,
            expected_files={},
        )


def test_preparer_rejects_reparse_like_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data_root = tmp_path / "data"
    archive = data_root / "archives" / "safe.whl"
    archive.parent.mkdir(parents=True)
    archive.write_bytes(b"trusted archive bytes")
    extracted = data_root / "extracted" / "sample"
    linked = extracted / "linked"
    linked.mkdir(parents=True)
    monkeypatch.setattr(
        "hyena_preparer.prepare._is_link_or_reparse", lambda path: path.name == "linked"
    )

    with pytest.raises(PreparationError, match="link or reparse point"):
        adopt_extracted_artifact(
            _manifest(archive),
            extracted,
            store=_store(archive),
            data_root=data_root,
            expected_files={},
        )


def test_a_nested_archive_is_carried_out_but_never_opened(tmp_path: Path) -> None:
    """Refusing the package outright left it with no verdict at all.

    The inner archive is copied as an opaque file -- opening it is what a
    decompression bomb needs -- and it appears in the inventory so SAST can report
    that part of the package was never scanned.
    """

    nested = tmp_path / "carried.whl"
    with zipfile.ZipFile(nested, "w") as handle:
        handle.writestr("package/module.py", "VALUE = 1\n")
        handle.writestr("package/bundle.zip", b"synthetic nested bytes")

    prepared = prepare_artifact(
        _manifest(nested), tmp_path / "carried-output", store=_store(nested)
    )

    paths = {entry.path for entry in prepared.files}
    assert "package/bundle.zip" in paths
    assert "package/module.py" in paths
    # url2pathname, the same conversion the SAST analyzer and the DAST executor
    # use. Stripping the leading slash by hand only looks right on Windows, where
    # the drive letter follows it -- on Linux it turns "/tmp/..." into a relative
    # "tmp/...", and the test then reads from the wrong place.
    extracted = Path(url2pathname(urlparse(prepared.extracted_root or "").path))
    # Copied verbatim: nothing was expanded out of it.
    assert (extracted / "package" / "bundle.zip").read_bytes() == b"synthetic nested bytes"


def _npm_tarball(
    path: Path, root_entry: str, *, extra: list[tarfile.TarInfo] | None = None
) -> Path:
    """An npm-shaped tarball that opens with a directory entry for the archive root."""

    with tarfile.open(path, "w:gz", format=tarfile.PAX_FORMAT) as handle:
        root = tarfile.TarInfo(root_entry)
        root.type = tarfile.DIRTYPE
        handle.addfile(root)
        for member in extra or []:
            handle.addfile(member)
        body = b'{"name": "fixture", "version": "1.0.0"}\n'
        info = tarfile.TarInfo("package/package.json")
        info.size = len(body)
        handle.addfile(info, io.BytesIO(body))
    return path


@pytest.mark.parametrize("root_entry", ["/", "./", "."])
def test_a_directory_entry_for_the_archive_root_is_skipped(tmp_path: Path, root_entry: str) -> None:
    """A packer that writes the root first ("/", which tarfile reads back as '') made
    every such archive be refused as unsafe."""

    archive = _npm_tarball(tmp_path / "rooted.tgz", root_entry)

    result = prepare_artifact(_manifest(archive), tmp_path / "prepared", store=_store(archive))

    assert {entry.path for entry in result.files} == {"package/package.json"}


def test_an_absolute_path_behind_a_root_entry_is_still_refused(tmp_path: Path) -> None:
    escaping = tarfile.TarInfo("/etc/cron.d/fixture")
    escaping.size = 0
    archive = _npm_tarball(tmp_path / "absolute.tgz", "/", extra=[escaping])

    with pytest.raises(PreparationError, match="unsafe archive path"):
        prepare_artifact(_manifest(archive), tmp_path / "prepared", store=_store(archive))


def test_a_file_without_a_name_is_still_refused(tmp_path: Path) -> None:
    archive = tmp_path / "nameless.tgz"
    with tarfile.open(archive, "w:gz") as handle:
        nameless = tarfile.TarInfo("")
        nameless.size = 1
        handle.addfile(nameless, io.BytesIO(b"x"))

    with pytest.raises(PreparationError, match="unsafe archive path"):
        prepare_artifact(_manifest(archive), tmp_path / "prepared", store=_store(archive))


def test_a_zip_root_directory_entry_is_skipped(tmp_path: Path) -> None:
    archive = tmp_path / "rooted.whl"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr(zipfile.ZipInfo("/"), b"")
        handle.writestr("safe_fixture/__init__.py", "VALUE = 1\n")

    result = prepare_artifact(_manifest(archive), tmp_path / "prepared", store=_store(archive))

    assert {entry.path for entry in result.files} == {"safe_fixture/__init__.py"}

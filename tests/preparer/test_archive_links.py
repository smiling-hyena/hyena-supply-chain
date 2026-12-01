"""Archive links are left out and listed, never created and never a reason to refuse."""

from __future__ import annotations

import io
import os
import stat
import tarfile
import zipfile
from pathlib import Path

import pytest
from hyena_preparer import ArchiveRejected, PreparationError, prepare_artifact
from hyena_worker.analyze import AnalyzeHandler
from hyena_worker.loop import PermanentJobFailure

from tests.preparer.test_prepare import _manifest, _store


def _tar_with_link(path: Path, *, hard: bool = False) -> Path:
    with tarfile.open(path, "w") as handle:
        data = b"# instructions\n"
        info = tarfile.TarInfo("package/CLAUDE.md")
        info.size = len(data)
        handle.addfile(info, io.BytesIO(data))
        link = tarfile.TarInfo("package/AGENTS.md")
        link.type = tarfile.LNKTYPE if hard else tarfile.SYMTYPE
        link.linkname = "package/CLAUDE.md" if hard else "CLAUDE.md"
        handle.addfile(link)
        escaping = tarfile.TarInfo("package/secrets")
        escaping.type = tarfile.SYMTYPE
        escaping.linkname = "../../../../etc/passwd"
        handle.addfile(escaping)
    return path


@pytest.mark.parametrize("hard", [False, True])
def test_a_tar_link_is_listed_and_not_created(tmp_path: Path, hard: bool) -> None:
    archive = _tar_with_link(tmp_path / "linked.tar", hard=hard)

    result = prepare_artifact(_manifest(archive), tmp_path / "prepared", store=_store(archive))

    assert {entry.path for entry in result.files} == {"package/CLAUDE.md"}
    assert result.skipped_links == ["package/AGENTS.md", "package/secrets"]
    root = tmp_path / "prepared" / str(result.artifact.artifact_id)
    assert not os.path.lexists(root / "package" / "AGENTS.md")
    assert not os.path.lexists(root / "package" / "secrets")


def test_a_zip_link_is_listed_and_not_created(tmp_path: Path) -> None:
    archive = tmp_path / "linked.whl"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("pkg/__init__.py", "VALUE = 1\n")
        link = zipfile.ZipInfo("pkg/AGENTS.md")
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        handle.writestr(link, "../../etc/passwd")

    result = prepare_artifact(_manifest(archive), tmp_path / "prepared", store=_store(archive))

    assert {entry.path for entry in result.files} == {"pkg/__init__.py"}
    assert result.skipped_links == ["pkg/AGENTS.md"]


def test_a_second_attempt_extracts_again_and_still_reports_its_links(tmp_path: Path) -> None:
    archive = _tar_with_link(tmp_path / "linked.tar")
    manifest = _manifest(archive)
    store = _store(archive)

    prepare_artifact(manifest, tmp_path / "prepared", store=store)
    again = prepare_artifact(manifest, tmp_path / "prepared", store=store)

    assert again.skipped_links == ["package/AGENTS.md", "package/secrets"]


def test_a_tree_cut_short_by_a_stopped_machine_is_replaced(tmp_path: Path) -> None:
    """Reusing it made SAST fail on every retry after a preemption."""

    archive = _tar_with_link(tmp_path / "linked.tar")
    manifest = _manifest(archive)
    store = _store(archive)
    prepared = tmp_path / "prepared"
    first = prepare_artifact(manifest, prepared, store=store)
    tree = prepared / str(first.artifact.artifact_id)
    (tree / "package" / "CLAUDE.md").unlink()
    (tree / "package" / "partial.tmp").write_bytes(b"")

    again = prepare_artifact(manifest, prepared, store=store)

    assert {entry.path for entry in again.files} == {"package/CLAUDE.md"}
    assert (tree / "package" / "CLAUDE.md").read_bytes() == b"# instructions\n"
    leftovers = [path for path in prepared.iterdir() if path.name.startswith(".")]
    assert [path.name for path in leftovers] == [".source"]


def test_a_staging_copy_left_by_a_stopped_attempt_does_not_block_the_next(tmp_path: Path) -> None:
    archive = _tar_with_link(tmp_path / "linked.tar")
    manifest = _manifest(archive)
    store = _store(archive)
    staging = tmp_path / "prepared" / ".source"
    staging.mkdir(parents=True)
    leftover = staging / f"{manifest.sha256}.archive"
    leftover.write_bytes(archive.read_bytes())
    leftover.chmod(0o400)

    result = prepare_artifact(manifest, tmp_path / "prepared", store=store)

    assert {entry.path for entry in result.files} == {"package/CLAUDE.md"}
    assert [path.name for path in staging.iterdir()] == [leftover.name]


def test_a_link_shadowed_by_a_file_of_the_same_name_is_still_refused(tmp_path: Path) -> None:
    """A second entry under a seen path shows a scanner one thing and an installer another."""

    archive = tmp_path / "shadow.tar"
    with tarfile.open(archive, "w") as handle:
        link = tarfile.TarInfo("package/index.js")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        handle.addfile(link)
        data = b"module.exports = 1;\n"
        info = tarfile.TarInfo("package/index.js")
        info.size = len(data)
        handle.addfile(info, io.BytesIO(data))

    with pytest.raises(ArchiveRejected, match="duplicate archive path"):
        prepare_artifact(_manifest(archive), tmp_path / "prepared", store=_store(archive))


def test_content_refusals_are_final_and_environment_failures_are_not(tmp_path: Path) -> None:
    archive = tmp_path / "traversal.whl"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("../escaped.py", "raise SystemExit\n")

    with pytest.raises(ArchiveRejected):
        prepare_artifact(_manifest(archive), tmp_path / "prepared", store=_store(archive))

    # A store that cannot hand over the bytes is not the archive's doing.
    manifest = _manifest(archive)
    empty_store = _store(tmp_path / "elsewhere" / "x")
    with pytest.raises(PreparationError) as raised:
        prepare_artifact(manifest, tmp_path / "prepared", store=empty_store)
    assert not isinstance(raised.value, ArchiveRejected)


def test_the_worker_records_a_refused_archive_without_retrying(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Refused once, recorded once: the job fails permanently and a report is left.

    The refusal is decided by verified bytes, and the next attempt reads the same bytes,
    so retrying only spends attempts.
    A real manifest is needed here because the handler writes a report for
    the refusal, and a refusal with no report is invisible everywhere a package is looked
    for.
    """

    def refuse(*_args, **_kwargs):  # type: ignore[no-untyped-def]
        raise ArchiveRejected("archive entry exceeds maximum file size")

    monkeypatch.setattr("hyena_worker.analyze.prepare_artifact", refuse)
    reports_root = tmp_path / "data" / "reports"
    handler = AnalyzeHandler(
        prepared_root=tmp_path / "data" / "prepared",
        reports_root=reports_root,
        store=object(),  # type: ignore[arg-type]
    )
    archive = tmp_path / "fixture.tar"
    with tarfile.open(archive, "w") as handle:
        payload = b"module.exports = 1;"
        info = tarfile.TarInfo("package/index.js")
        info.size = len(payload)
        handle.addfile(info, io.BytesIO(payload))
    manifest = _manifest(archive)

    with pytest.raises(PermanentJobFailure, match="ArchiveRejected"):
        handler._prepare(manifest, tmp_path / "data" / "prepared")

    written = list(reports_root.glob("*.json"))
    assert len(written) == 1
    assert "archive entry exceeds maximum file size" in written[0].read_text(encoding="utf-8")

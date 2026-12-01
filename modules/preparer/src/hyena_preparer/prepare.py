"""Extract tar/zip packages without invoking package-controlled code."""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import tarfile
import tempfile
import uuid
import zipfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from hyena_contracts import (
    ArtifactManifest,
    ArtifactReference,
    FileEntry,
    PreparedArtifact,
    StageOutcome,
)
from hyena_pipeline import ArtifactStore


class PreparationError(RuntimeError):
    pass


class ArchiveRejected(PreparationError):
    """The archive itself was refused: its bytes, not the environment, decided it.

    Another attempt reads the same verified bytes and is refused the same way, so a
    worker records this as final instead of spending retries on it. A store that could
    not be read, a disk that filled mid-copy and the like stay plain PreparationError.
    """


@dataclass(frozen=True)
class PreparationLimits:
    max_files: int = 100_000
    max_unpacked_bytes: int = 1024 * 1024 * 1024
    max_file_bytes: int = 100 * 1024 * 1024
    max_path_characters: int = 1024
    max_compression_ratio: float = 200.0
    # A nested archive is carried out as an opaque file and never opened. Opening it
    # is what a decompression bomb needs; copying it costs only its own bytes, which
    # the file, total and ratio limits above already bound.
    #
    # Refusing it outright meant the whole package got no verdict at all, while an archive inside a
    # package is
    # itself worth reporting, because it hides code from a scanner that reads source.
    # SAST raises it as an evasion signal instead. Set this to restore the refusal.
    reject_nested_archives: bool = False

    def __post_init__(self) -> None:
        if (
            self.max_files <= 0
            or self.max_unpacked_bytes <= 0
            or self.max_file_bytes <= 0
            or self.max_path_characters <= 0
            or self.max_compression_ratio <= 0
        ):
            raise ValueError("preparation limits must be positive")


def _require_reference(artifact: ArtifactManifest) -> ArtifactReference:
    reference = artifact.artifact_reference
    if reference is None:
        raise PreparationError("artifact has no verified artifact_reference")
    if artifact.size_bytes is not None and artifact.size_bytes != reference.size_bytes:
        raise PreparationError("artifact size does not match its manifest")
    if artifact.sha256 and artifact.sha256.casefold() != reference.sha256:
        raise PreparationError("artifact SHA-256 does not match its manifest")
    return reference


def _stage_archive(store: ArtifactStore, reference: ArtifactReference, output_root: Path) -> Path:
    """Stage verified bytes only under the approved extraction root for archive parsing."""

    staging_root = output_root / ".source"
    staging_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    # One name per attempt. A worker stopped between copy and unlink (a preemption,
    # a restart) leaves its copy behind, and a fixed name made every later attempt at
    # the same archive refuse to stage. Retention removes such leftovers after a day.
    destination = staging_root / f"{reference.sha256}-{uuid.uuid4().hex}.archive"
    store.copy_to(reference, destination)
    return destination


def _discard_tree(tree: Path, output_root: Path) -> None:
    """Remove an earlier attempt's extraction, renamed first so no reader sees half of it."""

    aside = output_root / f".{tree.name}-discard-{uuid.uuid4().hex}"
    os.replace(tree, aside)

    def writable(function: Callable[..., object], path: str, _error: BaseException) -> None:
        # Extracted trees may be read-only; the owner can remove them once the parent
        # directory is writable again.
        for target in (os.path.dirname(path), path):
            try:
                mode = os.lstat(target).st_mode
                if not stat.S_ISLNK(mode):
                    os.chmod(target, mode | stat.S_IWUSR | stat.S_IXUSR)
            except OSError:
                pass
        function(path)

    shutil.rmtree(aside, onexc=writable)


def _verify_store_reference(store: ArtifactStore, reference: ArtifactReference) -> None:
    """Consume the store's verified stream before adopting an existing extraction."""

    size = 0
    for chunk in store.iter_chunks(reference):
        size += len(chunk)
    if size != reference.size_bytes:
        raise PreparationError("verified artifact size changed during store read")


def _safe_relative_path(name: str, *, max_characters: int = 1024) -> Path:
    if len(name) > max_characters:
        raise ArchiveRejected("archive path exceeds maximum length")
    if "\\" in name:
        raise ArchiveRejected(f"backslash archive path is not allowed: {name!r}")
    pure = PurePosixPath(name)
    if (
        pure.is_absolute()
        or not pure.parts
        or ".." in pure.parts
        or any(":" in part for part in pure.parts)
    ):
        raise ArchiveRejected(f"unsafe archive path: {name!r}")
    cleaned = [part for part in pure.parts if part not in ("", ".")]
    if not cleaned:
        raise ArchiveRejected(f"empty archive path: {name!r}")
    return Path(*cleaned)


def _is_archive_root_directory(name: str, *, is_directory: bool) -> bool:
    """A directory entry that names the archive root itself: ``/``, ``.``, ``./``.

    Some packers write one first. It creates nothing, so there is nothing to refuse -- but
    tarfile strips a directory's trailing slash, ``/`` arrives as ``''``, and the path check
    read that as unsafe and refused the whole package, although each was an ordinary ``package/``
    tree behind a ``/``
    entry. Only directories: a file with no name, or anything under ``/``, is still
    refused by the path check.
    """

    if not is_directory or "\\" in name:
        return False
    return all(part in ("/", ".") for part in PurePosixPath(name).parts)


def _copy_limited(source, destination: Path, remaining: int, max_file_bytes: int) -> int:
    written = 0
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("xb") as output:
        while chunk := source.read(64 * 1024):
            written += len(chunk)
            if written > max_file_bytes:
                raise ArchiveRejected("archive entry exceeds maximum file size")
            if written > remaining:
                raise ArchiveRejected("archive exceeds maximum unpacked size")
            output.write(chunk)
    os.chmod(destination, 0o600)
    return written


# A second entry under a path already seen is how an archive shows a scanner one file and
# an installer another, so it is refused -- unless the two entries are the same regular
# file byte for byte, which can show nothing different to anyone. That was nearly all of the
# duplicate-path refusals (build tools that append a file twice), and each was a package
# the pipeline dropped unanalysed. The second copy is skipped; anything else under a seen
# path is still refused.
def _digest_limited(source, max_file_bytes: int) -> str:
    digest = hashlib.sha256()
    read = 0
    while chunk := source.read(64 * 1024):
        read += len(chunk)
        if read > max_file_bytes:
            raise ArchiveRejected("archive entry exceeds maximum file size")
        digest.update(chunk)
    return digest.hexdigest()


def _refuse_unless_identical(
    name: str, first: str | None, second_is_file: bool, read_second, max_file_bytes: int
) -> None:
    """Return when a repeated path repeats the same regular file; refuse otherwise.

    ``first`` is the digest of the entry already extracted under that path, ``None`` when
    it was not a regular file.
    """

    if first is None or not second_is_file:
        raise ArchiveRejected(f"duplicate archive path: {name!r}")
    with read_second() as source:
        if _digest_limited(source, max_file_bytes) != first:
            raise ArchiveRejected(f"duplicate archive path: {name!r} (different content)")


def _extract_tar(archive: Path, destination: Path, limits: PreparationLimits) -> list[str]:
    total = 0
    paths: set[Path] = set()
    canonical_paths: dict[str, str | None] = {}
    links: list[str] = []
    with tarfile.open(archive, mode="r:*") as handle:
        members = handle.getmembers()
        if len(members) > limits.max_files:
            raise ArchiveRejected("archive exceeds maximum file count")
        declared_total = sum(member.size for member in members if member.isfile())
        if declared_total > limits.max_unpacked_bytes:
            raise ArchiveRejected("archive exceeds maximum unpacked size")
        if declared_total / max(archive.stat().st_size, 1) > limits.max_compression_ratio:
            raise ArchiveRejected("archive exceeds maximum compression ratio")
        for member in members:
            if _is_archive_root_directory(member.name, is_directory=member.isdir()):
                continue
            relative = _safe_relative_path(member.name, max_characters=limits.max_path_characters)
            canonical = relative.as_posix().casefold()
            if canonical in canonical_paths:

                def read_tar_member(member=member):
                    source = handle.extractfile(member)
                    if source is None:
                        raise ArchiveRejected(f"cannot read tar entry: {member.name!r}")
                    return source

                _refuse_unless_identical(
                    member.name,
                    canonical_paths[canonical],
                    member.isfile() and member.size <= limits.max_file_bytes,
                    read_tar_member,
                    limits.max_file_bytes,
                )
                continue
            paths.add(relative)
            canonical_paths[canonical] = None
            target = destination / relative
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if member.issym() or member.islnk():
                links.append(relative.as_posix())
                continue
            if not member.isfile():
                raise ArchiveRejected(f"unsupported tar entry: {member.name!r}")
            if member.size > limits.max_file_bytes:
                raise ArchiveRejected("archive entry exceeds maximum file size")
            if limits.reject_nested_archives and _looks_like_archive(relative):
                raise ArchiveRejected("nested archives are not allowed")
            source = handle.extractfile(member)
            if source is None:
                raise ArchiveRejected(f"cannot read tar entry: {member.name!r}")
            with source:
                total += _copy_limited(
                    source,
                    target,
                    limits.max_unpacked_bytes - total,
                    limits.max_file_bytes,
                )
            canonical_paths[canonical] = _sha256(target)
    return links


def _extract_zip(archive: Path, destination: Path, limits: PreparationLimits) -> list[str]:
    total = 0
    paths: set[Path] = set()
    canonical_paths: dict[str, str | None] = {}
    links: list[str] = []
    with zipfile.ZipFile(archive) as handle:
        entries = handle.infolist()
        if len(entries) > limits.max_files:
            raise ArchiveRejected("archive exceeds maximum file count")
        declared_total = sum(entry.file_size for entry in entries if not entry.is_dir())
        compressed_total = sum(entry.compress_size for entry in entries if not entry.is_dir())
        if declared_total > limits.max_unpacked_bytes:
            raise ArchiveRejected("archive exceeds maximum unpacked size")
        if declared_total / max(compressed_total, 1) > limits.max_compression_ratio:
            raise ArchiveRejected("archive exceeds maximum compression ratio")
        for entry in entries:
            if _is_archive_root_directory(entry.filename, is_directory=entry.is_dir()):
                continue
            relative = _safe_relative_path(
                entry.filename, max_characters=limits.max_path_characters
            )
            canonical = relative.as_posix().casefold()
            if canonical in canonical_paths:
                entry_mode = entry.external_attr >> 16
                _refuse_unless_identical(
                    entry.filename,
                    canonical_paths[canonical],
                    not entry.is_dir()
                    and not stat.S_ISLNK(entry_mode)
                    and not entry.flag_bits & 0x1
                    and entry.file_size <= limits.max_file_bytes,
                    lambda entry=entry: handle.open(entry, mode="r"),
                    limits.max_file_bytes,
                )
                continue
            paths.add(relative)
            canonical_paths[canonical] = None
            target = destination / relative
            mode = entry.external_attr >> 16
            if stat.S_ISLNK(mode):
                links.append(relative.as_posix())
                continue
            if entry.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if entry.flag_bits & 0x1:
                raise ArchiveRejected(
                    f"encrypted archive entry is not supported: {entry.filename!r}"
                )
            if entry.file_size > limits.max_file_bytes:
                raise ArchiveRejected("archive entry exceeds maximum file size")
            if limits.reject_nested_archives and _looks_like_archive(relative):
                raise ArchiveRejected("nested archives are not allowed")
            with handle.open(entry, mode="r") as source:
                total += _copy_limited(
                    source,
                    target,
                    limits.max_unpacked_bytes - total,
                    limits.max_file_bytes,
                )
            canonical_paths[canonical] = _sha256(target)
    return links


_ARCHIVE_SUFFIXES = (".zip", ".tar", ".tar.gz", ".tgz", ".whl")


def _looks_like_archive(path: Path) -> bool:
    return path.as_posix().casefold().endswith(_ARCHIVE_SUFFIXES)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(64 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _is_link_or_reparse(path: Path) -> bool:
    junction_check = getattr(path, "is_junction", None)
    if path.is_symlink() or bool(junction_check and junction_check()):
        return True
    try:
        stat_result = path.stat(follow_symlinks=False)
    except (FileNotFoundError, OSError):
        return False
    attributes = getattr(stat_result, "st_file_attributes", 0)
    return bool(attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400))


def _require_data_path(path: Path, data_root: Path, label: str) -> Path:
    resolved_root = data_root.resolve(strict=True)
    resolved = path.resolve(strict=True)
    if resolved == resolved_root or not resolved.is_relative_to(resolved_root):
        raise PreparationError(f"{label} must be a descendant of the approved data root")

    current = resolved_root
    if _is_link_or_reparse(current):
        raise PreparationError("approved data root must not be a link or reparse point")
    for part in resolved.relative_to(resolved_root).parts:
        current /= part
        if _is_link_or_reparse(current):
            raise PreparationError(f"{label} contains a link or reparse point")
    return resolved


def _walk_regular_files(root: Path) -> list[Path]:
    files: list[Path] = []
    pending = [root]
    while pending:
        directory = pending.pop()
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    path = Path(entry.path)
                    if _is_link_or_reparse(path):
                        raise PreparationError("extracted root contains a link or reparse point")
                    if entry.is_dir(follow_symlinks=False):
                        pending.append(path)
                    elif entry.is_file(follow_symlinks=False):
                        files.append(path)
                    else:
                        raise PreparationError("extracted root contains a special filesystem entry")
        except OSError as error:
            raise PreparationError(f"cannot inventory extracted root: {error}") from error
    return sorted(files, key=lambda path: path.relative_to(root).as_posix())


def _validated_expected_inventory(expected_files: Mapping[str, int]) -> dict[str, int]:
    validated: dict[str, int] = {}
    canonical_paths: set[str] = set()
    for name, size in expected_files.items():
        relative = _safe_relative_path(name).as_posix()
        canonical = relative.casefold()
        if canonical in canonical_paths:
            raise PreparationError(f"duplicate expected inventory path: {name!r}")
        if size < 0:
            raise PreparationError(f"negative expected inventory size: {name!r}")
        canonical_paths.add(canonical)
        validated[relative] = size
    return validated


LANGUAGES = {
    ".c": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".go": "go",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".py": "python",
    ".rs": "rust",
    ".ts": "typescript",
    ".tsx": "typescript",
}


def _inventory(root: Path) -> list[FileEntry]:
    files = []
    for path in _walk_regular_files(root):
        files.append(
            FileEntry(
                path=path.relative_to(root).as_posix(),
                size_bytes=path.stat().st_size,
                sha256=_sha256(path),
                language=LANGUAGES.get(path.suffix.lower()),
            )
        )
    return files


def adopt_extracted_artifact(
    artifact: ArtifactManifest,
    extracted_root: Path,
    *,
    store: ArtifactStore,
    data_root: Path,
    expected_files: Mapping[str, int],
) -> PreparedArtifact:
    """Adopt a previously validated extraction without running or extracting package code.

    The caller supplies the archive inventory recorded by the trusted extraction boundary. The
    source archive hash, approved ``data/`` boundary, filesystem entry types, paths, and sizes are
    rechecked before the shared ``PreparedArtifact`` contract is returned.
    """

    reference = _require_reference(artifact)
    if not store.exists(reference):
        raise PreparationError("verified artifact is unavailable from the approved store")
    _verify_store_reference(store, reference)

    root = _require_data_path(extracted_root, data_root, "extracted root")
    if not root.is_dir():
        raise PreparationError("extracted root must be a directory")

    files = _walk_regular_files(root)
    actual_inventory = {path.relative_to(root).as_posix(): path.stat().st_size for path in files}
    expected_inventory = _validated_expected_inventory(expected_files)
    if actual_inventory != expected_inventory:
        raise PreparationError("extracted inventory does not match the trusted extraction record")

    return PreparedArtifact(
        artifact=artifact,
        outcome=StageOutcome.SUCCEEDED,
        extracted_root=root.as_uri(),
        files=[
            FileEntry(
                path=path.relative_to(root).as_posix(),
                size_bytes=path.stat().st_size,
                sha256=_sha256(path),
                language=LANGUAGES.get(path.suffix.lower()),
            )
            for path in files
        ],
    )


def _reason(error: Exception, destination: Path) -> str:
    """Describe a failure by its archive-relative path, keeping the scratch directory out of it."""

    filename = getattr(error, "filename", None)
    if isinstance(error, OSError) and filename:
        entry = Path(filename)
        relative = entry.relative_to(destination) if entry.is_relative_to(destination) else entry
        return f"{error.strerror or type(error).__name__}: {relative.as_posix()!r}"
    return str(error)


def _extract(archive: Path, destination: Path, limits: PreparationLimits) -> list[str]:
    """Extract a package archive, reporting every hostile or malformed input as PreparationError.

    Archive contents are attacker-controlled, so a colliding path, a corrupt member, or any other
    filesystem error must become a recordable stage failure rather than an uncaught exception.

    Links are never created. They used to refuse the whole package, and packages now commonly
    ship one (an alias doc pointing at another doc), and refusing cost
    the package its verdict; creating the link is what an
    extraction must not do. So the link is left out and its path returned, and SAST reports
    what was not extracted. Returns those paths.
    """

    try:
        if zipfile.is_zipfile(archive):
            return _extract_zip(archive, destination, limits)
        if tarfile.is_tarfile(archive):
            return _extract_tar(archive, destination, limits)
        raise ArchiveRejected("unsupported package archive format")
    except (ValueError, tarfile.TarError, zipfile.BadZipFile) as error:
        # A corrupt archive reads the same way every time.
        raise ArchiveRejected(
            f"cannot extract package archive: {_reason(error, destination)}"
        ) from error
    except OSError as error:
        raise PreparationError(
            f"cannot extract package archive: {_reason(error, destination)}"
        ) from error


def prepare_artifact(
    artifact: ArtifactManifest,
    output_root: Path,
    *,
    store: ArtifactStore,
    limits: PreparationLimits | None = None,
) -> PreparedArtifact:
    limits = limits or PreparationLimits()
    reference = _require_reference(artifact)
    if not store.exists(reference):
        raise PreparationError("verified artifact is unavailable from the approved store")

    output_root.mkdir(parents=True, exist_ok=True)
    destination = output_root / str(artifact.artifact_id)
    archive = _stage_archive(store, reference, output_root)
    temporary = Path(tempfile.mkdtemp(prefix=f".{artifact.artifact_id}-", dir=output_root))
    try:
        links = _extract(archive, temporary, limits)
        if destination.is_symlink() or (destination.exists() and not destination.is_dir()):
            raise PreparationError("existing extraction destination is not a directory")
        if destination.exists():
            # An earlier attempt extracted it and failed later. Its tree is not reused:
            # a machine stopped mid-write can leave it short of files, and SAST then
            # fails on every retry. It is set aside and replaced by the fresh one.
            _discard_tree(destination, output_root)
        os.replace(temporary, destination)
    except Exception:
        shutil.rmtree(temporary, ignore_errors=True)
        raise
    finally:
        # LocalArtifactStore deliberately stages artifacts read-only.  Windows
        # does not allow deleting such a file, so grant owner write access only
        # for this short-lived local staging copy before removing it.
        archive.chmod(0o600)
        archive.unlink(missing_ok=True)

    return PreparedArtifact(
        artifact=artifact,
        outcome=StageOutcome.SUCCEEDED,
        extracted_root=destination.resolve().as_uri(),
        files=_inventory(destination),
        skipped_links=links,
    )

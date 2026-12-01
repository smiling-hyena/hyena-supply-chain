"""Cloud-neutral artifact storage boundary and a fail-closed local implementation."""

from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol
from uuid import UUID

from hyena_contracts import ArtifactReference, PackageRef


class ArtifactStorageError(RuntimeError):
    """A quarantined artifact could not be stored or verified safely."""


class ArtifactIntegrityError(ArtifactStorageError):
    """Downloaded bytes did not match their declared identity."""


class ArtifactLimitError(ArtifactStorageError):
    """An artifact or the quarantine exceeded an explicit storage limit."""


class ArtifactStore(Protocol):
    """Backend-independent artifact operations used by collection workers."""

    def store_stream(
        self,
        *,
        analysis_id: UUID,
        package: PackageRef,
        filename: str,
        media_type: str,
        chunks: Iterable[bytes],
        expected_sha256: str | None = None,
        expected_size: int | None = None,
        source_metadata: Mapping[str, object] | None = None,
    ) -> ArtifactReference: ...

    def read_bytes(self, reference: ArtifactReference) -> bytes: ...

    def iter_chunks(
        self, reference: ArtifactReference, *, chunk_size: int = 1024 * 1024
    ) -> Iterable[bytes]: ...

    def copy_to(self, reference: ArtifactReference, destination: Path) -> None: ...

    def exists(self, reference: ArtifactReference) -> bool: ...


def _is_link_or_reparse(path: Path) -> bool:
    junction_check = getattr(path, "is_junction", None)
    if path.is_symlink() or bool(junction_check and junction_check()):
        return True
    try:
        value = path.stat(follow_symlinks=False)
    except OSError:
        return False
    attributes = getattr(value, "st_file_attributes", 0)
    return bool(attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400))


class LocalArtifactStore:
    """Content-addressed quarantine rooted below an explicit ``data/`` directory.

    Paths never enter public contracts. Bytes are first written to an analysis-scoped partial,
    checked for size and SHA-256, and published with an atomic hard-link operation that cannot
    overwrite an existing content object.
    """

    def __init__(
        self,
        root: Path,
        *,
        max_artifact_bytes: int = 100 * 1024 * 1024,
        quota_bytes: int = 10 * 1024 * 1024 * 1024,
    ) -> None:
        if max_artifact_bytes <= 0 or quota_bytes <= 0:
            raise ValueError("artifact limits must be positive")
        if max_artifact_bytes > quota_bytes:
            raise ValueError("artifact limit cannot exceed quarantine quota")
        root.mkdir(parents=True, exist_ok=True)
        self._root = root.resolve(strict=True)
        if "data" not in {part.casefold() for part in self._root.parts}:
            raise ArtifactStorageError("local artifact root must be below a data/ directory")
        self._assert_private_root()
        self._partial_root = self._root / ".partial"
        self._content_root = self._root / "quarantine"
        self._partial_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._content_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._max_artifact_bytes = max_artifact_bytes
        self._quota_bytes = quota_bytes

    def _assert_private_root(self) -> None:
        current = self._root
        while True:
            if _is_link_or_reparse(current):
                raise ArtifactStorageError("artifact root must not contain links or reparse points")
            if current.name.casefold() == "data" or current.parent == current:
                return
            current = current.parent

    def _content_path(self, sha256: str) -> Path:
        if len(sha256) != 64 or any(character not in "0123456789abcdef" for character in sha256):
            raise ArtifactStorageError("invalid SHA-256 content identity")
        # The logical URI keeps the ``sha256:`` algorithm prefix. The physical filename uses
        # only hexadecimal characters because a colon is invalid on Windows filesystems.
        return self._content_root / sha256

    def _used_bytes(self) -> int:
        return sum(
            candidate.stat().st_size
            for candidate in self._content_root.iterdir()
            if candidate.is_file() and not _is_link_or_reparse(candidate)
        )

    @staticmethod
    def _validate_filename(filename: str) -> None:
        if (
            not filename
            or filename in {".", ".."}
            or "/" in filename
            or "\\" in filename
            or ":" in filename
        ):
            raise ArtifactStorageError("artifact filename must be a plain basename")

    def store_stream(
        self,
        *,
        analysis_id: UUID,
        package: PackageRef,
        filename: str,
        media_type: str,
        chunks: Iterable[bytes],
        expected_sha256: str | None = None,
        expected_size: int | None = None,
        source_metadata: Mapping[str, object] | None = None,
    ) -> ArtifactReference:
        self._validate_filename(filename)
        if expected_size is not None and expected_size < 0:
            raise ArtifactStorageError("expected artifact size must not be negative")
        if expected_size is not None and expected_size > self._max_artifact_bytes:
            raise ArtifactLimitError("artifact exceeds maximum size")
        expected_hash = expected_sha256.casefold() if expected_sha256 else None
        if expected_hash and (
            len(expected_hash) != 64
            or any(character not in "0123456789abcdef" for character in expected_hash)
        ):
            raise ArtifactStorageError("invalid expected SHA-256")

        partial = self._partial_root / f"{analysis_id}.partial"
        digest = hashlib.sha256()
        written = 0
        try:
            with partial.open("xb") as output:
                for chunk in chunks:
                    if not isinstance(chunk, bytes):
                        raise ArtifactStorageError("artifact stream must yield bytes")
                    written += len(chunk)
                    if written > self._max_artifact_bytes:
                        raise ArtifactLimitError("artifact exceeds maximum size")
                    digest.update(chunk)
                    output.write(chunk)
                output.flush()
                os.fsync(output.fileno())

            actual_hash = digest.hexdigest()
            if expected_size is not None and written != expected_size:
                raise ArtifactIntegrityError("artifact size does not match metadata")
            if expected_hash is not None and actual_hash != expected_hash:
                raise ArtifactIntegrityError("artifact SHA-256 does not match metadata")

            destination = self._content_path(actual_hash)
            if destination.exists():
                if _is_link_or_reparse(destination) or destination.stat().st_size != written:
                    raise ArtifactIntegrityError("existing content object failed validation")
                partial.unlink()
            else:
                if self._used_bytes() + written > self._quota_bytes:
                    raise ArtifactLimitError("quarantine storage quota exceeded")
                try:
                    os.link(partial, destination)
                except FileExistsError as error:
                    if destination.stat().st_size != written:
                        raise ArtifactIntegrityError(
                            "concurrent content object failed validation"
                        ) from error
                partial.unlink()
                os.chmod(destination, 0o400)

            content_id = f"sha256:{actual_hash}"
            return ArtifactReference(
                artifact_id=content_id,
                analysis_id=analysis_id,
                package=package,
                filename=filename,
                media_type=media_type,
                size_bytes=written,
                sha256=actual_hash,
                artifact_uri=f"artifact://quarantine/{content_id}",
                source_metadata=dict(source_metadata or {}),
            )
        except Exception:
            partial.unlink(missing_ok=True)
            raise

    def _validated_path(self, reference: ArtifactReference) -> Path:
        path = self._content_path(reference.sha256)
        if not path.is_file() or _is_link_or_reparse(path):
            raise ArtifactStorageError("quarantined artifact is missing")
        if path.stat().st_size != reference.size_bytes:
            raise ArtifactIntegrityError("quarantined artifact size changed")
        return path

    def read_bytes(self, reference: ArtifactReference) -> bytes:
        path = self._validated_path(reference)
        value = path.read_bytes()
        if hashlib.sha256(value).hexdigest() != reference.sha256:
            raise ArtifactIntegrityError("quarantined artifact content changed")
        return value

    def iter_chunks(
        self,
        reference: ArtifactReference,
        *,
        chunk_size: int = 1024 * 1024,
    ) -> Iterable[bytes]:
        """Stream verified quarantine bytes without materializing them on the host heap."""

        if chunk_size <= 0:
            raise ValueError("artifact chunk size must be positive")
        path = self._validated_path(reference)
        digest = hashlib.sha256()
        read = 0
        with path.open("rb") as source:
            while chunk := source.read(chunk_size):
                digest.update(chunk)
                read += len(chunk)
                yield chunk
        if read != reference.size_bytes or digest.hexdigest() != reference.sha256:
            raise ArtifactIntegrityError("quarantined artifact content changed during transfer")

    def exists(self, reference: ArtifactReference) -> bool:
        try:
            self._validated_path(reference)
        except ArtifactStorageError:
            return False
        return True

    def copy_to(self, reference: ArtifactReference, destination: Path) -> None:
        """Copy one verified object to an explicitly supplied private staging path."""

        if destination.exists() or _is_link_or_reparse(destination):
            raise ArtifactStorageError("artifact staging destination already exists or is unsafe")
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        digest = hashlib.sha256()
        written = 0
        try:
            with destination.open("xb") as output:
                for chunk in self.iter_chunks(reference):
                    digest.update(chunk)
                    written += len(chunk)
                    output.write(chunk)
                output.flush()
                os.fsync(output.fileno())
            if written != reference.size_bytes or digest.hexdigest() != reference.sha256:
                raise ArtifactIntegrityError("staged artifact identity changed during copy")
            os.chmod(destination, 0o400)
        except Exception:
            destination.unlink(missing_ok=True)
            raise

    def remove_stale_partials(
        self,
        *,
        older_than: datetime,
        active_analysis_ids: set[UUID],
    ) -> int:
        if older_than.tzinfo is None:
            raise ValueError("partial cutoff must be timezone-aware")
        removed = 0
        for partial in self._partial_root.glob("*.partial"):
            try:
                analysis_id = UUID(partial.stem)
            except ValueError:
                continue
            modified = datetime.fromtimestamp(partial.stat().st_mtime, tz=UTC)
            if analysis_id not in active_analysis_ids and modified < older_than:
                partial.unlink()
                removed += 1
        return removed


def transfer_verified_artifact(
    source: ArtifactStore,
    destination: ArtifactStore,
    reference: ArtifactReference,
) -> ArtifactReference:
    """Copy exactly one immutable object across an artifact-store boundary.

    The destination independently verifies the declared size and SHA-256. No package
    filename is used as a filesystem path and no package content is interpreted.
    """

    transferred = destination.store_stream(
        analysis_id=reference.analysis_id,
        package=reference.package,
        filename=reference.filename,
        media_type=reference.media_type,
        chunks=source.iter_chunks(reference),
        expected_sha256=reference.sha256,
        expected_size=reference.size_bytes,
        source_metadata={"transfer": "verified-store-boundary"},
    )
    if (
        transferred.artifact_id != reference.artifact_id
        or transferred.sha256 != reference.sha256
        or transferred.size_bytes != reference.size_bytes
    ):
        raise ArtifactIntegrityError("destination content identity changed during transfer")
    return transferred

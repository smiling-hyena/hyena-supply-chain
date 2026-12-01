"""Stage one verified artifact reference for an already-isolated DAST runtime."""

from __future__ import annotations

from pathlib import Path

from hyena_contracts import ArtifactReference
from hyena_pipeline import ArtifactStore


class ArtifactNotFoundError(RuntimeError):
    pass


def stage_artifact_reference(
    reference: ArtifactReference,
    *,
    store: ArtifactStore,
    work_root: Path,
) -> Path:
    """Copy one immutable object into a DAST-private inbox without using host paths.

    The concrete store is supplied by the DAST VM composition root. It must therefore refer to
    bytes that have already crossed the verified analysis-to-DAST transfer boundary.
    """

    if not store.exists(reference):
        raise ArtifactNotFoundError("verified artifact is unavailable from the DAST store")
    root = work_root.resolve(strict=True)
    inbox = root / "transfer-inbox" / str(reference.analysis_id)
    destination = inbox / f"{reference.sha256}.artifact"
    if destination.exists():
        raise ArtifactNotFoundError("refusing to reuse a DAST staging object")
    store.copy_to(reference, destination)
    return destination

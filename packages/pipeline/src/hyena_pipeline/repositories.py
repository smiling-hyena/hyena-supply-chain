"""Idempotent persistence adapters for public contract models."""

from __future__ import annotations

from hyena_contracts import ArtifactManifest, RegistryEvent
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from hyena_pipeline.models import ArtifactRecord, CollectorCheckpoint, RawEvent, utc_now


def record_raw_event(session: Session, event: RegistryEvent) -> bool:
    values = {
        "id": event.event_id,
        "ecosystem": event.package.ecosystem.value,
        "source_event_id": event.source_event_id,
        "source_position": event.source_position,
        "event_type": event.event_type.value,
        "package_name": event.package.name,
        "package_version": event.package.version,
        "published_at": event.published_at,
        "observed_at": event.observed_at,
        "raw_payload": event.raw_payload,
    }
    statement = (
        insert(RawEvent)
        .values(**values)
        .on_conflict_do_nothing(constraint="uq_raw_event_source")
        .returning(RawEvent.id)
    )
    return session.execute(statement).scalar_one_or_none() is not None


def record_artifact(session: Session, artifact: ArtifactManifest) -> bool:
    values = {
        "id": artifact.artifact_id,
        "source_event_id": artifact.source_event_id,
        "ecosystem": artifact.package.ecosystem.value,
        "package_name": artifact.package.name,
        "package_version": artifact.package.version,
        "filename": artifact.filename,
        "distribution_type": artifact.distribution_type,
        "download_url": artifact.download_url,
        "registry_hashes": artifact.registry_hashes,
        "size_bytes": artifact.size_bytes,
        "sha256": artifact.sha256,
        "artifact_reference": (
            artifact.artifact_reference.model_dump(mode="json")
            if artifact.artifact_reference
            else None
        ),
        "status": artifact.status.value,
        "collected_at": artifact.collected_at,
        "artifact_metadata": artifact.metadata,
    }
    statement = (
        insert(ArtifactRecord)
        .values(**values)
        .on_conflict_do_nothing(index_elements=[ArtifactRecord.id])
        .returning(ArtifactRecord.id)
    )
    return session.execute(statement).scalar_one_or_none() is not None


def read_checkpoint(session: Session, ecosystem: str) -> str | None:
    """Where this feed was last read to, or None if it has never been read.

    None and "0" are different answers: the first means nothing has been recorded,
    the second is a position. A poller that treats them the same re-reads from the
    beginning of a stream that has one.
    """

    checkpoint = session.get(CollectorCheckpoint, ecosystem)
    return checkpoint.position if checkpoint is not None else None


def write_checkpoint(session: Session, ecosystem: str, position: str) -> None:
    """Record how far this feed has been read.

    Written after the rows it covers are queued, never before: a checkpoint ahead of
    the queue is a set of packages nobody will look at, and nothing afterwards can
    tell that they were missed.
    """

    statement = (
        insert(CollectorCheckpoint)
        .values(ecosystem=ecosystem, position=position, updated_at=utc_now())
        .on_conflict_do_update(
            index_elements=[CollectorCheckpoint.ecosystem],
            set_={"position": position, "updated_at": utc_now()},
        )
    )
    session.execute(statement)

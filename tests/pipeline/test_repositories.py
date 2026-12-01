from __future__ import annotations

from uuid import uuid4

import pytest
from hyena_contracts import (
    ArtifactManifest,
    Ecosystem,
    PackageRef,
    RegistryEvent,
    RegistryEventType,
)
from hyena_pipeline.models import ArtifactRecord, RawEvent
from hyena_pipeline.repositories import record_artifact, record_raw_event
from sqlalchemy import func, select
from sqlalchemy.orm import Session


@pytest.mark.postgres
def test_pypi_release_and_file_events_are_preserved_by_serial(postgres_engine) -> None:
    with Session(postgres_engine) as session, session.begin():
        for serial, event_type in (
            ("101", RegistryEventType.RELEASE_CREATED),
            ("102", RegistryEventType.ARTIFACT_ADDED),
            ("103", RegistryEventType.ARTIFACT_ADDED),
        ):
            inserted = record_raw_event(
                session,
                RegistryEvent(
                    source_event_id=f"pypi:{serial}",
                    source_position=serial,
                    event_type=event_type,
                    package=PackageRef(ecosystem=Ecosystem.PYPI, name="example", version="1.0.0"),
                    raw_payload={"serial": serial},
                ),
            )
            assert inserted
        duplicate = RegistryEvent(
            source_event_id="pypi:103",
            event_type=RegistryEventType.ARTIFACT_ADDED,
            package=PackageRef(ecosystem=Ecosystem.PYPI, name="example", version="1.0.0"),
            raw_payload={"serial": "103"},
        )
        assert not record_raw_event(session, duplicate)
        assert session.scalar(select(func.count()).select_from(RawEvent)) == 3


@pytest.mark.postgres
def test_all_pypi_distribution_files_are_independent_artifacts(postgres_engine) -> None:
    filenames = [
        "example-1.0.0.tar.gz",
        "example-1.0.0-py3-none-any.whl",
        "example-1.0.0-cp312-manylinux.whl",
    ]
    with Session(postgres_engine) as session, session.begin():
        for index, filename in enumerate(filenames):
            assert record_artifact(
                session,
                ArtifactManifest(
                    artifact_id=uuid4(),
                    source_event_id=f"pypi:{100 + index}",
                    package=PackageRef(ecosystem=Ecosystem.PYPI, name="example", version="1.0.0"),
                    filename=filename,
                    distribution_type="sdist" if filename.endswith("tar.gz") else "wheel",
                    download_url=f"https://example.invalid/{filename}",
                ),
            )
        assert session.scalar(select(func.count()).select_from(ArtifactRecord)) == 3

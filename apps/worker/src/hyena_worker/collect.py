"""The collect worker: one fetch job in, one artifact in quarantine out.

The download itself is ``hyena_collector.fetch_artifact``, unchanged -- pinned
transport, host allowlist, size limits, and the two activation keys. This handler
adds the queue around it and nothing else, so the safety properties stay where they
were reviewed.

**The two keys stay on now.** ``HYENA_COLLECTOR_MODE`` and
``HYENA_COLLECTOR_FETCH_CONFIRM`` were a one-time approval for a batch someone was
watching. A daemon that runs for a day has them set for that whole day, which changes
what they mean: they no longer say "a person approved this package", only "this
machine is allowed to collect". What is collected is decided by the priority the
poller recorded. Clearing ``HYENA_COLLECTOR_MODE`` is still the stop switch, and it
takes effect on the next job because the policy is read per job, not at startup.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_URL, uuid5

from hyena_collector import (
    AddressResolver,
    ArtifactTooLarge,
    CollectorSafetyError,
    FetchPolicy,
    FetchRequest,
    FetchTransport,
    fetch_artifact,
)
from hyena_contracts import (
    REGISTRY_CONTEXT_METADATA_KEY,
    ArtifactManifest,
    ArtifactStatus,
    Ecosystem,
    JobType,
    PackageRef,
)
from hyena_contracts.io import dump_model
from hyena_pipeline import ArtifactStore
from hyena_pipeline.queue import enqueue_job
from hyena_pipeline.repositories import record_artifact
from sqlalchemy.orm import Session, sessionmaker

from hyena_worker.loop import ClaimedJob, PermanentJobFailure
from hyena_worker.refused import refused_report

LOGGER = logging.getLogger("hyena.collect")


class CollectInputError(ValueError):
    """The queued job did not describe a package this worker can fetch."""


@dataclass(frozen=True, slots=True)
class ResolvedArtifact:
    """What the registry says about the file to download."""

    filename: str
    media_type: str
    download_url: str
    expected_sha256: str | None = None
    expected_size: int | None = None
    # When the registry says the version was published; carried to the report so a
    # notification can say how long after publication the verdict came.
    published_at: datetime | None = None
    # The package's history as of that publication (hyena_collector.npm_registry_context).
    # Carried in the manifest's metadata to SAST, which turns it into evidence.
    registry_context: dict[str, Any] | None = None


# Resolving a version to a download URL is a registry metadata read, so it is
# injected for the same reason discovery is: nothing here reaches a registry on its
# own, and a test supplies its own resolver.
Resolver = Callable[[PackageRef], ResolvedArtifact]


@dataclass(frozen=True, slots=True)
class CollectHandler:
    sessions: sessionmaker[Session]
    store: ArtifactStore
    resolver: Resolver
    address_resolver: AddressResolver
    transport: FetchTransport
    # Where a refusal is recorded. None keeps the old behaviour -- the refusal only
    # reaches the job row -- for callers that have no report directory, which is what
    # the tests that predate this used.
    reports_root: Path | None = None

    def __call__(self, job: ClaimedJob, renew: Callable[[], None]) -> str | None:
        request = _parse(job.input_ref)
        package = PackageRef(
            ecosystem=request["ecosystem"], name=request["name"], version=request["version"]
        )
        resolved = self.resolver(package)

        # Resolving talks to the registry and the download can take a while; renew
        # before spending the lease on bytes.
        renew()

        analysis_id = uuid5(
            NAMESPACE_URL,
            f"hyena:collect:{package.ecosystem.value}:{package.name}:{package.version}",
        )
        try:
            reference = fetch_artifact(
                FetchRequest(
                    analysis_id=analysis_id,
                    package=package,
                    filename=resolved.filename,
                    media_type=resolved.media_type,
                    download_url=resolved.download_url,
                    expected_sha256=resolved.expected_sha256,
                    expected_size=resolved.expected_size,
                    source_metadata={"source_event_id": request["source_event_id"]},
                ),
                # Read per job, so clearing the mode stops collection at the next job
                # instead of at the next restart.
                policy=FetchPolicy.from_env(),
                resolver=self.address_resolver,
                transport=self.transport,
                store=self.store,
            )
        except CollectorSafetyError as error:
            # A refused download used to leave nothing but the job row: no artifact row,
            # no report, so the package appeared in no dashboard list, no aggregate and no
            # review queue. The job still fails permanently -- the same
            # metadata refuses the same way -- and this is the record.
            self._record_refusal(analysis_id, package, request, resolved, error)
            raise PermanentJobFailure(f"collection refused: {error}") from error

        manifest = ArtifactManifest(
            artifact_id=analysis_id,
            source_event_id=request["source_event_id"],
            package=package,
            filename=resolved.filename,
            distribution_type=request.get("distribution_type") or "sdist",
            download_url=resolved.download_url,
            size_bytes=reference.size_bytes,
            sha256=reference.sha256,
            artifact_reference=reference,
            status=ArtifactStatus.AVAILABLE,
            collected_at=reference.collected_at,
            published_at=resolved.published_at,
            metadata={
                **(
                    {REGISTRY_CONTEXT_METADATA_KEY: resolved.registry_context}
                    if resolved.registry_context
                    else {}
                ),
                **_priority_metadata(request),
            },
            metadata_risk_score=request.get("metadata_risk_score"),
            priority_reasons=list(request.get("priority_reasons") or ()),
        )

        with self.sessions() as session, session.begin():
            record_artifact(session, manifest)
            enqueue_job(
                session,
                idempotency_key=f"analyze:{analysis_id}",
                job_type=JobType.PREPARE,
                artifact_id=analysis_id,
                input_ref=manifest.model_dump_json(),
                # The order the poller chose is carried forward: a package that was
                # collected first should not then wait behind a quieter one.
                priority=manifest.metadata_risk_score or 0,
            )
        return str(reference.artifact_id)

    def _record_refusal(
        self,
        analysis_id: Any,
        package: PackageRef,
        request: dict,
        resolved: ResolvedArtifact,
        error: CollectorSafetyError,
    ) -> None:
        """Leave the two records a refused download should leave, and never raise.

        The artifact row is the database's own answer -- ``OVERSIZE`` for a size refusal,
        ``FETCH_FAILED`` for one about hosts, redirects or media types -- and the report
        is what the dashboard, the aggregates and the review queue read. Both are best
        effort: the refusal is already decided, and failing to record it must not turn a
        clean permanent failure into a crash the loop reads differently.
        """

        oversize = isinstance(error, ArtifactTooLarge)
        manifest = ArtifactManifest(
            artifact_id=analysis_id,
            source_event_id=request["source_event_id"],
            package=package,
            filename=resolved.filename,
            distribution_type=request.get("distribution_type") or "sdist",
            download_url=resolved.download_url,
            # No bytes crossed, so there is no reference, no digest and no size. The
            # status is what says which.
            status=ArtifactStatus.OVERSIZE if oversize else ArtifactStatus.FETCH_FAILED,
            published_at=resolved.published_at,
            metadata=_priority_metadata(request),
            metadata_risk_score=request.get("metadata_risk_score"),
            priority_reasons=list(request.get("priority_reasons") or ()),
        )
        try:
            with self.sessions() as session, session.begin():
                record_artifact(session, manifest)
        except Exception:
            LOGGER.warning("could not record the refused artifact row", exc_info=True)
        if self.reports_root is None:
            return
        try:
            self.reports_root.mkdir(parents=True, exist_ok=True)
            report = refused_report(
                manifest,
                stage="collect",
                refusal="oversize" if oversize else "fetch_refused",
                detail=str(error),
            )
            dump_model(self.reports_root / f"{report.report_id}.json", report)
        except Exception:
            LOGGER.warning("could not write the refusal report", exc_info=True)


def _parse(input_ref: str | None) -> dict:
    if not input_ref:
        raise CollectInputError("fetch job carries no package to collect")
    try:
        payload = json.loads(input_ref)
    except json.JSONDecodeError as error:
        raise CollectInputError("fetch job input is not JSON") from error
    if not isinstance(payload, dict):
        raise CollectInputError("fetch job input must be an object")
    for field in ("ecosystem", "name", "version", "source_event_id"):
        if not payload.get(field):
            raise CollectInputError(f"fetch job input is missing {field}")
    try:
        payload["ecosystem"] = Ecosystem(payload["ecosystem"])
    except ValueError as error:
        raise CollectInputError("fetch job names an unsupported ecosystem") from error
    return payload


def _priority_metadata(request: dict[str, Any]) -> dict[str, Any]:
    """Keep the discovery snapshot with its original score, not a later registry lookup."""
    details = request.get("priority_details")
    if not isinstance(details, dict):
        return {}
    if (
        details.get("schema_version") != 1
        or details.get("package_name") != request.get("name")
        or details.get("package_version") != request.get("version")
    ):
        return {}
    return {"collector_priority_details": details}

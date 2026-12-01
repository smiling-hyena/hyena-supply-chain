"""Turn what the registries are publishing into fetch jobs, in risk order.

The poller reads change feeds and writes queue rows. It never downloads an artifact:
the bytes are the collect worker's job, behind its own two activation keys. Keeping
that split means a poller bug can, at worst, enqueue work -- not fetch something.

Discovery itself is injected as ``DiscoverySource``. The registries are the one part
of this that cannot be exercised offline, so the daemon does not reach for them on
its own: a caller supplies the source, and the tests supply a fake.

Order, not judgement. ``metadata_risk_score`` decides which package is looked at
first when more arrive than can be analysed. It is a queue position derived from
registry metadata, and no analysis stage reads it as evidence.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from hyena_contracts import Ecosystem, JobType
from hyena_pipeline.queue import enqueue_job
from sqlalchemy.orm import Session, sessionmaker


@dataclass(frozen=True, slots=True)
class DiscoveredTarget:
    """One package version a feed reported, with the position it was seen at."""

    ecosystem: Ecosystem
    name: str
    version: str
    source_event_id: str
    # None where the feed carries no resumable position. PyPI's public RSS feeds do
    # not, and recording that is better than inventing one.
    source_position: str | None = None
    metadata_risk_score: int | None = None
    priority_reasons: Sequence[str] = ()
    priority_details: dict[str, Any] | None = None

    @property
    def idempotency_key(self) -> str:
        return f"fetch:{self.ecosystem.value}:{self.name}:{self.version}"


class DiscoverySource(Protocol):
    """Reads registry change feeds. Injected, never constructed here."""

    def poll(self) -> Iterable[DiscoveredTarget]: ...


def _job_input(target: DiscoveredTarget) -> str:
    return json.dumps(
        {
            "ecosystem": target.ecosystem.value,
            "name": target.name,
            "version": target.version,
            "source_event_id": target.source_event_id,
            "source_position": target.source_position,
            "metadata_risk_score": target.metadata_risk_score,
            "priority_reasons": list(target.priority_reasons),
            "priority_details": target.priority_details,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def enqueue_targets(session: Session, targets: Iterable[DiscoveredTarget]) -> tuple[int, int]:
    """Enqueue one fetch job per target. Returns (enqueued, already queued).

    A feed replays: npm resumes from a sequence and PyPI has no position at all, so
    the same version arrives more than once. The idempotency key is the package
    version, so a replay is a no-op rather than a second download.
    """

    enqueued = 0
    duplicates = 0
    for target in targets:
        _, inserted = enqueue_job(
            session,
            idempotency_key=target.idempotency_key,
            job_type=JobType.FETCH,
            input_ref=_job_input(target),
            priority=target.metadata_risk_score or 0,
        )
        if inserted:
            enqueued += 1
        else:
            duplicates += 1
    return enqueued, duplicates


@dataclass(frozen=True, slots=True)
class Poller:
    """One pass of the poller: read the feeds, enqueue what they reported."""

    sessions: sessionmaker[Session]
    source: DiscoverySource

    def poll_once(self) -> tuple[int, int]:
        targets = list(self.source.poll())
        with self.sessions() as session, session.begin():
            return enqueue_targets(session, targets)

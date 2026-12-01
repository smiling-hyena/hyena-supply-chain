"""A job postponed because a shared service is down keeps its attempts."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime, timedelta

import pytest
from hyena_contracts import JobStatus, JobType
from hyena_pipeline.models import Base, Job
from hyena_pipeline.queue import claim_job, enqueue_job, postpone_job
from sqlalchemy import Engine, create_engine, select
from sqlalchemy.orm import Session

# SQLite hands datetimes back without a zone, so this test keeps them all naive.
STARTED = datetime(2026, 1, 1, 0, 13)
LEASE = timedelta(hours=1)
WORKER = "analyze@vm:147"


@pytest.fixture
def engine() -> Iterator[Engine]:
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    try:
        yield engine
    finally:
        engine.dispose()


def _claim(engine: Engine, minutes: int = 0) -> Job | None:
    with Session(engine) as session, session.begin():
        job = claim_job(
            session, worker_id=WORKER, lease_for=LEASE, now=STARTED + timedelta(minutes=minutes)
        )
        if job is not None:
            session.flush()
            session.expunge(job)
        return job


def _postpone(engine: Engine, job: Job, minutes: int) -> None:
    with Session(engine) as session, session.begin():
        postpone_job(
            session,
            job_id=job.id,
            worker_id=WORKER,
            reason="model server unavailable: HTTP 404",
            delay=timedelta(minutes=5),
            now=STARTED + timedelta(minutes=minutes),
        )


def test_a_postponed_job_keeps_its_attempts_through_a_long_outage(engine) -> None:
    with Session(engine) as session, session.begin():
        enqueue_job(session, idempotency_key="prepare:a", job_type=JobType.PREPARE)

    # Many tries over an outage, more than the attempts a failure would have allowed.
    minutes = 0
    for _ in range(10):
        job = _claim(engine, minutes)
        assert job is not None
        _postpone(engine, job, minutes)
        # Not claimable before the delay has passed.
        assert _claim(engine, minutes + 1) is None
        minutes += 6

    with Session(engine) as session:
        stored = session.scalar(select(Job).where(Job.idempotency_key == "prepare:a"))
        assert stored is not None
        assert stored.status == JobStatus.RETRY_WAIT.value
        assert stored.attempts == 0
        assert stored.last_error == "model server unavailable: HTTP 404"
        assert stored.claimed_by is None

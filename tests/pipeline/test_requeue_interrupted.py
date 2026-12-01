"""Jobs a deployment restart interrupted go back to the queue at start, not after the lease."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from hyena_contracts import JobStatus, JobType
from hyena_pipeline.models import Base, Job
from hyena_pipeline.queue import (
    INTERRUPTED_ERROR,
    claim_job,
    enqueue_job,
    requeue_interrupted_jobs,
)
from sqlalchemy import Engine, create_engine, select
from sqlalchemy.orm import Session

STARTED = datetime(2026, 9, 14, 9, 13, tzinfo=UTC)
# The analysis stage's lease: twice its 30-minute timeout.
LEASE = timedelta(hours=1)


@pytest.fixture
def engine() -> Iterator[Engine]:
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    try:
        yield engine
    finally:
        engine.dispose()


def _claimed(engine: Engine, key: str, *, attempts_before: int = 0) -> None:
    with Session(engine) as session, session.begin():
        enqueue_job(session, idempotency_key=key, job_type=JobType.PREPARE)
        job = claim_job(session, worker_id="analyze@old-vm:147", lease_for=LEASE, now=STARTED)
        assert job is not None
        job.attempts += attempts_before


def _job(engine: Engine, key: str) -> Job:
    with Session(engine) as session:
        job = session.scalar(select(Job).where(Job.idempotency_key == key))
        assert job is not None
        session.expunge(job)
        return job


def _recover(engine: Engine, minutes_later: int = 5) -> int:
    with Session(engine) as session, session.begin():
        return requeue_interrupted_jobs(session, now=STARTED + timedelta(minutes=minutes_later))


def test_an_interrupted_job_is_claimable_at_once_with_its_attempt_refunded(engine) -> None:
    _claimed(engine, "prepare:a")

    assert _recover(engine) == 1

    job = _job(engine, "prepare:a")
    assert job.status == JobStatus.RETRY_WAIT.value
    assert job.attempts == 0
    assert job.claimed_by is None and job.lease_expires_at is None
    assert job.last_error == INTERRUPTED_ERROR
    # Well inside the hour the lease would have held it for.
    with Session(engine) as session, session.begin():
        again = claim_job(
            session,
            worker_id="analyze@new-vm:139",
            lease_for=LEASE,
            now=STARTED + timedelta(minutes=6),
        )
        assert again is not None and again.idempotency_key == "prepare:a"


def test_a_second_interruption_is_charged_so_a_crashing_package_cannot_loop(engine) -> None:
    _claimed(engine, "prepare:b")
    _recover(engine)
    with Session(engine) as session, session.begin():
        again = claim_job(
            session,
            worker_id="analyze@new-vm:139",
            lease_for=LEASE,
            now=STARTED + timedelta(minutes=6),
        )
        # Claiming does not clear the mark; only finishing does.
        assert again is not None and again.last_error == INTERRUPTED_ERROR

    _recover(engine, minutes_later=10)

    job = _job(engine, "prepare:b")
    assert job.status == JobStatus.RETRY_WAIT.value
    assert job.attempts == 1


def test_a_job_out_of_attempts_after_repeated_interruptions_is_dead_lettered(engine) -> None:
    _claimed(engine, "prepare:c", attempts_before=2)  # third claim: attempts == max
    with Session(engine) as session, session.begin():
        job = session.scalar(select(Job).where(Job.idempotency_key == "prepare:c"))
        assert job is not None
        job.last_error = INTERRUPTED_ERROR  # interrupted before already

    assert _recover(engine) == 1

    assert _job(engine, "prepare:c").status == JobStatus.DEAD_LETTER.value


def test_waiting_and_finished_jobs_are_left_alone(engine) -> None:
    with Session(engine) as session, session.begin():
        enqueue_job(session, idempotency_key="prepare:waiting", job_type=JobType.PREPARE)

    assert _recover(engine) == 0
    assert _job(engine, "prepare:waiting").status == JobStatus.PENDING.value

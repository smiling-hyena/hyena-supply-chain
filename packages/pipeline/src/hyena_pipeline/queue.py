"""PostgreSQL leased queue primitives.

Every function mutates the caller's transaction but never commits it. Workers decide their own
transaction boundary so claiming and publishing state changes remain explicit.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, cast
from uuid import UUID, uuid4

from hyena_contracts import JobStatus, JobType, PipelineStatus
from sqlalchemy import (
    ColumnElement,
    DateTime,
    Select,
    and_,
    case,
    extract,
    func,
    literal,
    or_,
    select,
    update,
)
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.engine import CursorResult
from sqlalchemy.orm import Session

from hyena_pipeline.models import Job, PipelineRun


class LeaseLostError(RuntimeError):
    pass


LEASE_EXPIRED_ERROR = "worker lease expired"
INTERRUPTED_ERROR = "worker interrupted: the deployment restarted while it held the job"


def utc_now() -> datetime:
    return datetime.now(UTC)


def _fail_pipeline_run(
    session: Session, pipeline_run_id: UUID | None, *, stage: str, error: str | None
) -> None:
    """Mark the owning pipeline failed when one of its jobs is dead-lettered."""

    if pipeline_run_id is None:
        return
    pipeline = session.get(PipelineRun, pipeline_run_id, with_for_update=True)
    if pipeline is None:
        return
    pipeline.status = PipelineStatus.FAILED.value
    pipeline.failed_stage = stage
    pipeline.error = error


def enqueue_job(
    session: Session,
    *,
    idempotency_key: str,
    job_type: JobType,
    artifact_id: UUID | None = None,
    pipeline_run_id: UUID | None = None,
    input_ref: str | None = None,
    priority: int = 0,
    max_attempts: int = 3,
    available_at: datetime | None = None,
) -> tuple[Job, bool]:
    job_id = uuid4()
    created_at = utc_now()
    statement = (
        insert(Job)
        .values(
            id=job_id,
            idempotency_key=idempotency_key,
            job_type=job_type.value,
            artifact_id=artifact_id,
            pipeline_run_id=pipeline_run_id,
            input_ref=input_ref,
            priority=priority,
            max_attempts=max_attempts,
            attempts=0,
            available_at=available_at or created_at,
            status=JobStatus.PENDING.value,
            created_at=created_at,
            updated_at=created_at,
        )
        .on_conflict_do_nothing(constraint="uq_jobs_idempotency_key")
        .returning(Job.id)
    )
    inserted_id = session.execute(statement).scalar_one_or_none()
    if inserted_id is None:
        job = session.scalar(select(Job).where(Job.idempotency_key == idempotency_key))
        if job is None:
            raise RuntimeError("idempotent job insert lost its conflicting row")
        return job, False
    job = session.get(Job, inserted_id)
    if job is None:
        raise RuntimeError("inserted job could not be loaded")
    return job, True


# A waiting job gains one point of priority for every this many seconds, so a package
# the metadata score put last still comes up: a 100-point gap closes in fifty hours.
# Without it a steady stream of high scores would starve the rest for as long as the
# stream lasts. Job.priority itself is left as queued; only the order ages.
AGING_SECONDS_PER_POINT = 30 * 60


def claim_order(now: datetime) -> ColumnElement[Any]:
    """The claim order's key: queued priority plus a point per AGING_SECONDS_PER_POINT waited."""

    waited = extract("epoch", literal(now, DateTime(timezone=True)) - Job.created_at)
    return Job.priority + func.floor(waited / AGING_SECONDS_PER_POINT)


def _claim_query(now: datetime, job_types: Sequence[JobType] | None) -> Select[tuple[Job]]:
    eligible = or_(
        Job.status == JobStatus.PENDING.value,
        and_(
            Job.status == JobStatus.RETRY_WAIT.value,
            Job.available_at <= now,
        ),
    )
    statement = select(Job).where(eligible)
    if job_types:
        statement = statement.where(Job.job_type.in_([value.value for value in job_types]))
    return statement.order_by(claim_order(now).desc(), Job.created_at).with_for_update(
        skip_locked=True
    )


def claim_job(
    session: Session,
    *,
    worker_id: str,
    lease_for: timedelta,
    job_types: Sequence[JobType] | None = None,
    now: datetime | None = None,
) -> Job | None:
    if not worker_id.strip():
        raise ValueError("worker_id must not be empty")
    if lease_for <= timedelta(0):
        raise ValueError("lease_for must be positive")
    claimed_at = now or utc_now()
    job = session.scalar(_claim_query(claimed_at, job_types).limit(1))
    if job is None:
        return None
    job.status = JobStatus.RUNNING.value
    job.claimed_by = worker_id
    job.claimed_at = claimed_at
    job.lease_expires_at = claimed_at + lease_for
    job.attempts += 1
    session.flush()
    return job


def _owned_running_job(
    session: Session,
    job_id: UUID,
    worker_id: str,
    *,
    now: datetime,
) -> Job:
    job = session.get(Job, job_id, with_for_update=True)
    if job is None:
        raise LeaseLostError(f"job {job_id} no longer exists")
    if job.status != JobStatus.RUNNING.value or job.claimed_by != worker_id:
        raise LeaseLostError(f"worker {worker_id} does not own running job {job_id}")
    if job.lease_expires_at is None or job.lease_expires_at <= now:
        raise LeaseLostError(f"lease for job {job_id} has expired")
    return job


def renew_lease(
    session: Session,
    *,
    job_id: UUID,
    worker_id: str,
    lease_for: timedelta,
    now: datetime | None = None,
) -> Job:
    if lease_for <= timedelta(0):
        raise ValueError("lease_for must be positive")
    renewed_at = now or utc_now()
    job = _owned_running_job(session, job_id, worker_id, now=renewed_at)
    job.lease_expires_at = renewed_at + lease_for
    session.flush()
    return job


def succeed_job(
    session: Session,
    *,
    job_id: UUID,
    worker_id: str,
    output_ref: str | None = None,
    now: datetime | None = None,
) -> Job:
    job = _owned_running_job(session, job_id, worker_id, now=now or utc_now())
    job.status = JobStatus.SUCCEEDED.value
    job.output_ref = output_ref
    job.claimed_by = None
    job.claimed_at = None
    job.lease_expires_at = None
    job.last_error = None
    session.flush()
    return job


def fail_job(
    session: Session,
    *,
    job_id: UUID,
    worker_id: str,
    error: str,
    retry_after: timedelta = timedelta(seconds=30),
    now: datetime | None = None,
    permanent: bool = False,
) -> Job:
    failed_at = now or utc_now()
    job = _owned_running_job(session, job_id, worker_id, now=failed_at)
    job.last_error = error[:4000]
    if permanent:
        # A failure the next attempt would repeat exactly. Spending the remaining
        # attempts on it only re-runs every stage before the one that fails -- for an
        # analysis that is the sandbox, minutes each time.
        job.attempts = max(job.attempts, job.max_attempts)
    job.claimed_by = None
    job.claimed_at = None
    job.lease_expires_at = None
    if job.attempts >= job.max_attempts:
        job.status = JobStatus.DEAD_LETTER.value
        _fail_pipeline_run(session, job.pipeline_run_id, stage=job.job_type, error=job.last_error)
    else:
        job.status = JobStatus.RETRY_WAIT.value
        job.available_at = failed_at + retry_after
    session.flush()
    return job


def postpone_job(
    session: Session,
    *,
    job_id: UUID,
    worker_id: str,
    reason: str,
    delay: timedelta,
    now: datetime | None = None,
) -> Job:
    """Give a job back without spending the attempt it was claimed with.

    For a failure that is not the job's: a service every job needs is down. If the
    model server is unreachable for hours, every analysis would otherwise spend all its
    attempts on it and be dead-lettered. A postponed job keeps its
    attempts and comes back once ``delay`` has passed.
    """

    moment = now or utc_now()
    job = _owned_running_job(session, job_id, worker_id, now=moment)
    job.attempts = max(job.attempts - 1, 0)
    job.last_error = reason[:4000]
    job.claimed_by = None
    job.claimed_at = None
    job.lease_expires_at = None
    job.status = JobStatus.RETRY_WAIT.value
    job.available_at = moment + delay
    session.flush()
    return job


def requeue_interrupted_jobs(session: Session, *, now: datetime | None = None) -> int:
    """Return every running job to the queue at once. Returns how many.

    **Only for a caller that knows no live worker holds a lease** -- a deployment whose
    database no other process shares, at start, before any worker runs. Anything still
    ``running`` then belongs to a worker that no longer exists.

    The lease would free those jobs on its own, but only when it expires: an hour for the
    analysis stage (twice its 30-minute timeout). When a preemptible analysis host is
    reclaimed, the analyses it was running would sit locked for that whole hour.

    The attempt the interrupted claim spent is refunded once: a preemption says nothing
    about the package. A job already interrupted before keeps the charge, so a package
    that itself brings the deployment down cannot be retried forever.
    """

    moment = now or utc_now()
    running = Job.status == JobStatus.RUNNING.value
    released: dict[str, Any] = {
        "status": JobStatus.RETRY_WAIT.value,
        "available_at": moment,
        "claimed_by": None,
        "claimed_at": None,
        "lease_expires_at": None,
        "last_error": INTERRUPTED_ERROR,
        "updated_at": moment,
    }
    first_time = session.execute(
        update(Job)
        .where(running, or_(Job.last_error.is_(None), Job.last_error != INTERRUPTED_ERROR))
        .values(attempts=case((Job.attempts > 0, Job.attempts - 1), else_=0), **released)
        .execution_options(synchronize_session=False)
    )
    again = session.execute(
        update(Job)
        .where(running, Job.attempts < Job.max_attempts)
        .values(**released)
        .execution_options(synchronize_session=False)
    )
    exhausted = session.execute(
        update(Job)
        .where(running)
        .values(
            status=JobStatus.DEAD_LETTER.value,
            claimed_by=None,
            claimed_at=None,
            lease_expires_at=None,
            last_error=INTERRUPTED_ERROR,
            updated_at=moment,
        )
        .returning(Job.job_type, Job.pipeline_run_id)
        .execution_options(synchronize_session=False)
    ).all()
    for job_type, pipeline_run_id in exhausted:
        _fail_pipeline_run(session, pipeline_run_id, stage=job_type, error=INTERRUPTED_ERROR)
    session.flush()
    return (
        (cast(CursorResult[Any], first_time).rowcount or 0)
        + (cast(CursorResult[Any], again).rowcount or 0)
        + len(exhausted)
    )


def requeue_expired_jobs(session: Session, *, now: datetime | None = None) -> int:
    """Recover jobs whose worker died without releasing its lease.

    A crashed worker never reaches ``fail_job``, so the attempt limit has to be applied here too.
    Jobs with attempts left return to the queue; jobs that already spent their last attempt are
    dead-lettered instead of being retried forever. Returns how many jobs were recovered.
    """

    expired_at = now or utc_now()
    expired = (
        Job.status == JobStatus.RUNNING.value,
        Job.lease_expires_at.is_not(None),
        Job.lease_expires_at <= expired_at,
    )
    released: dict[str, Any] = {
        "claimed_by": None,
        "claimed_at": None,
        "lease_expires_at": None,
        "last_error": LEASE_EXPIRED_ERROR,
        "updated_at": expired_at,
    }

    exhausted = session.execute(
        update(Job)
        .where(*expired, Job.attempts >= Job.max_attempts)
        .values(status=JobStatus.DEAD_LETTER.value, **released)
        .returning(Job.job_type, Job.pipeline_run_id)
        .execution_options(synchronize_session=False)
    ).all()
    for job_type, pipeline_run_id in exhausted:
        _fail_pipeline_run(session, pipeline_run_id, stage=job_type, error=LEASE_EXPIRED_ERROR)

    requeued = session.execute(
        update(Job)
        .where(*expired, Job.attempts < Job.max_attempts)
        .values(status=JobStatus.RETRY_WAIT.value, available_at=expired_at, **released)
        .execution_options(synchronize_session=False)
    )
    session.flush()
    return len(exhausted) + (cast(CursorResult[Any], requeued).rowcount or 0)

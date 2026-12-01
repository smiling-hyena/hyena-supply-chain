"""The database-backed ``JobSource``.

One session per queue operation, committed before the handler runs. Holding a
transaction open across a DAST run would keep a row locked for minutes and make the
lease meaningless -- the lease is the mechanism precisely because the work outlives
any transaction that could protect it.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import timedelta
from uuid import UUID

from hyena_contracts import JobType
from hyena_pipeline.queue import (
    LeaseLostError,
    claim_job,
    fail_job,
    postpone_job,
    renew_lease,
    requeue_expired_jobs,
    succeed_job,
)
from sqlalchemy.orm import Session, sessionmaker

from hyena_worker.loop import ClaimedJob, LeaseLost


@dataclass(frozen=True, slots=True)
class QueueJobSource:
    sessions: sessionmaker[Session]
    worker_id: str
    job_types: Sequence[JobType]
    lease_for: timedelta

    def claim(self) -> ClaimedJob | None:
        with self.sessions() as session, session.begin():
            job = claim_job(
                session,
                worker_id=self.worker_id,
                lease_for=self.lease_for,
                job_types=list(self.job_types),
            )
            if job is None:
                return None
            return ClaimedJob(
                job_id=job.id,
                job_type=job.job_type,
                input_ref=job.input_ref,
                attempts=job.attempts,
                max_attempts=job.max_attempts,
            )

    def renew(self, job_id: UUID) -> None:
        with self.sessions() as session, session.begin():
            try:
                renew_lease(
                    session,
                    job_id=job_id,
                    worker_id=self.worker_id,
                    lease_for=self.lease_for,
                )
            except LeaseLostError as error:
                raise LeaseLost(str(error)) from error

    def succeed(self, job_id: UUID, output_ref: str | None) -> None:
        with self.sessions() as session, session.begin():
            try:
                succeed_job(session, job_id=job_id, worker_id=self.worker_id, output_ref=output_ref)
            except LeaseLostError as error:
                raise LeaseLost(str(error)) from error

    def fail(self, job_id: UUID, error: str, *, permanent: bool = False) -> None:
        with self.sessions() as session, session.begin():
            try:
                fail_job(
                    session,
                    job_id=job_id,
                    worker_id=self.worker_id,
                    error=error,
                    permanent=permanent,
                )
            except LeaseLostError as lost:
                raise LeaseLost(str(lost)) from lost

    def postpone(self, job_id: UUID, reason: str, delay_seconds: float) -> None:
        with self.sessions() as session, session.begin():
            try:
                postpone_job(
                    session,
                    job_id=job_id,
                    worker_id=self.worker_id,
                    reason=reason,
                    delay=timedelta(seconds=delay_seconds),
                )
            except LeaseLostError as lost:
                raise LeaseLost(str(lost)) from lost

    def requeue_expired(self) -> int:
        with self.sessions() as session, session.begin():
            return requeue_expired_jobs(session)

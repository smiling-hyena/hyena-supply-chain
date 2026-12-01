from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from hyena_contracts import JobStatus, JobType
from hyena_pipeline.models import ArtifactRecord, Job, PipelineRun
from hyena_pipeline.queue import (
    AGING_SECONDS_PER_POINT,
    LeaseLostError,
    _claim_query,  # pyright: ignore[reportPrivateUsage]
    claim_job,
    enqueue_job,
    fail_job,
    renew_lease,
    requeue_expired_jobs,
    succeed_job,
)
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Session


@pytest.mark.postgres
def test_expired_lease_is_requeued_and_claimed_by_another_worker(postgres_engine) -> None:
    started = datetime(2026, 8, 20, 10, 0, tzinfo=UTC)
    with Session(postgres_engine) as session, session.begin():
        enqueue_job(session, idempotency_key="fetch:one", job_type=JobType.FETCH)
        first = claim_job(
            session,
            worker_id="worker-a",
            lease_for=timedelta(seconds=10),
            now=started,
        )
        assert first is not None
        first_id = first.id

    with Session(postgres_engine) as session, session.begin():
        assert requeue_expired_jobs(session, now=started + timedelta(seconds=11)) == 1
        second = claim_job(
            session,
            worker_id="worker-b",
            lease_for=timedelta(seconds=10),
            now=started + timedelta(seconds=11),
        )
        assert second is not None
        assert second.id == first_id
        assert second.claimed_by == "worker-b"
        assert second.attempts == 2


@pytest.mark.postgres
def test_claimed_job_is_not_claimed_twice(postgres_engine) -> None:
    with Session(postgres_engine) as session, session.begin():
        enqueue_job(session, idempotency_key="fetch:one", job_type=JobType.FETCH)
        assert claim_job(session, worker_id="worker-a", lease_for=timedelta(minutes=1)) is not None
        assert claim_job(session, worker_id="worker-b", lease_for=timedelta(minutes=1)) is None


@pytest.mark.postgres
def test_expired_worker_cannot_publish_success(postgres_engine) -> None:
    started = datetime(2026, 8, 20, 10, 0, tzinfo=UTC)
    with Session(postgres_engine) as session, session.begin():
        job, _ = enqueue_job(session, idempotency_key="fetch:expired", job_type=JobType.FETCH)
        claim_job(
            session,
            worker_id="worker-a",
            lease_for=timedelta(seconds=10),
            now=started,
        )
        with pytest.raises(LeaseLostError, match="expired"):
            succeed_job(
                session,
                job_id=job.id,
                worker_id="worker-a",
                now=started + timedelta(seconds=11),
            )


@pytest.mark.postgres
def test_enqueue_is_idempotent(postgres_engine) -> None:
    with Session(postgres_engine) as session, session.begin():
        first, first_created = enqueue_job(
            session, idempotency_key="fetch:same", job_type=JobType.FETCH
        )
        second, second_created = enqueue_job(
            session, idempotency_key="fetch:same", job_type=JobType.FETCH
        )
        assert first_created
        assert not second_created
        assert first.id == second.id


@pytest.mark.postgres
def test_dead_letter_marks_pipeline_failed(postgres_engine) -> None:
    with Session(postgres_engine) as session, session.begin():
        artifact_id = uuid4()
        session.add(
            ArtifactRecord(
                id=artifact_id,
                source_event_id="fixture:queue",
                ecosystem="npm",
                package_name="queue-fixture",
                package_version="1.0.0",
                filename="queue-fixture.tgz",
                distribution_type="tarball",
                download_url="https://example.invalid/queue-fixture.tgz",
                status="pending",
            )
        )
        pipeline = PipelineRun(artifact_id=artifact_id, status="running")
        session.add(pipeline)
        session.flush()
        job, _ = enqueue_job(
            session,
            idempotency_key="sast:one",
            job_type=JobType.SAST,
            artifact_id=artifact_id,
            pipeline_run_id=pipeline.id,
            max_attempts=1,
        )
        claimed = claim_job(session, worker_id="worker-a", lease_for=timedelta(minutes=1))
        assert claimed is not None
        failed = fail_job(
            session,
            job_id=job.id,
            worker_id="worker-a",
            error="analysis failed",
        )
        assert failed.status == JobStatus.DEAD_LETTER.value
        assert pipeline.status == "failed"
        assert pipeline.failed_stage == "sast"
        assert pipeline.error == "analysis failed"


@pytest.mark.postgres
def test_repeatedly_crashing_worker_stops_at_the_attempt_limit(postgres_engine) -> None:
    now = datetime(2026, 8, 20, 10, 0, tzinfo=UTC)
    with Session(postgres_engine) as session, session.begin():
        artifact_id = uuid4()
        session.add(
            ArtifactRecord(
                id=artifact_id,
                source_event_id="fixture:crash",
                ecosystem="npm",
                package_name="crash-fixture",
                package_version="1.0.0",
                filename="crash-fixture.tgz",
                distribution_type="tarball",
                download_url="https://example.invalid/crash-fixture.tgz",
                status="pending",
            )
        )
        pipeline = PipelineRun(artifact_id=artifact_id, status="running")
        session.add(pipeline)
        session.flush()
        pipeline_id = pipeline.id
        job, _ = enqueue_job(
            session,
            idempotency_key="sast:crash",
            job_type=JobType.SAST,
            artifact_id=artifact_id,
            pipeline_run_id=pipeline_id,
            max_attempts=2,
        )
        job_id = job.id

    # The worker dies every time, so it never reaches fail_job and only the lease expires.
    claims = 0
    for _ in range(5):
        with Session(postgres_engine) as session, session.begin():
            claimed = claim_job(
                session, worker_id="crasher", lease_for=timedelta(seconds=10), now=now
            )
            if claimed is None:
                break
            claims += 1
        now += timedelta(seconds=11)
        with Session(postgres_engine) as session, session.begin():
            requeue_expired_jobs(session, now=now)

    assert claims == 2
    with Session(postgres_engine) as session:
        dead = session.get(Job, job_id)
        assert dead is not None
        assert dead.status == JobStatus.DEAD_LETTER.value
        assert dead.attempts == 2
        failed = session.get(PipelineRun, pipeline_id)
        assert failed is not None
        assert failed.status == "failed"
        assert failed.failed_stage == "sast"


@pytest.mark.postgres
def test_worker_can_renew_lease_and_publish_after_original_expiry(postgres_engine) -> None:
    started = datetime(2026, 8, 20, 10, 0, tzinfo=UTC)
    with Session(postgres_engine) as session, session.begin():
        job, _ = enqueue_job(session, idempotency_key="sast:renew", job_type=JobType.SAST)
        claim_job(
            session,
            worker_id="worker-a",
            lease_for=timedelta(seconds=10),
            now=started,
        )
        renewed = renew_lease(
            session,
            job_id=job.id,
            worker_id="worker-a",
            lease_for=timedelta(seconds=20),
            now=started + timedelta(seconds=5),
        )
        assert renewed.lease_expires_at == started + timedelta(seconds=25)
        succeeded = succeed_job(
            session,
            job_id=job.id,
            worker_id="worker-a",
            output_ref="artifact://quarantine/sha256:" + "0" * 64,
            now=started + timedelta(seconds=11),
        )
        assert succeeded.status == JobStatus.SUCCEEDED.value


@pytest.mark.postgres
def test_failed_job_waits_then_retries_without_losing_identity(postgres_engine) -> None:
    started = datetime(2026, 8, 20, 10, 0, tzinfo=UTC)
    with Session(postgres_engine) as session, session.begin():
        job, _ = enqueue_job(
            session,
            idempotency_key="sast:retry",
            job_type=JobType.SAST,
            max_attempts=2,
        )
        claimed = claim_job(
            session,
            worker_id="worker-a",
            lease_for=timedelta(seconds=10),
            now=started,
        )
        assert claimed is not None
        failed = fail_job(
            session,
            job_id=job.id,
            worker_id="worker-a",
            error="synthetic transient failure",
            retry_after=timedelta(seconds=30),
            now=started + timedelta(seconds=1),
        )
        assert failed.status == JobStatus.RETRY_WAIT.value
        assert (
            claim_job(
                session,
                worker_id="worker-b",
                lease_for=timedelta(seconds=10),
                now=started + timedelta(seconds=29),
            )
            is None
        )
        retried = claim_job(
            session,
            worker_id="worker-b",
            lease_for=timedelta(seconds=10),
            now=started + timedelta(seconds=31),
        )
        assert retried is not None
        assert retried.id == job.id
        assert retried.attempts == 2


def test_the_claim_order_ages_waiting_jobs() -> None:
    # Priority alone would let a stream of high metadata scores starve the rest.
    sql = str(
        _claim_query(datetime(2026, 9, 30, tzinfo=UTC), None).compile(dialect=postgresql.dialect())
    )
    order = sql.split("ORDER BY", 1)[1]
    assert order.index("jobs.priority + floor(EXTRACT(epoch FROM") < order.index("DESC")
    assert "jobs.created_at FOR UPDATE SKIP LOCKED" in order


def test_the_claim_order_adds_one_point_every_thirty_minutes() -> None:
    assert AGING_SECONDS_PER_POINT == 30 * 60


@pytest.mark.postgres
def test_an_old_low_priority_job_overtakes_a_fresh_high_one(postgres_engine) -> None:
    now = datetime(2026, 9, 30, 12, 0, tzinfo=UTC)
    with Session(postgres_engine) as session, session.begin():
        old, _ = enqueue_job(
            session, idempotency_key="fetch:old-low", job_type=JobType.FETCH, priority=0
        )
        fresh, _ = enqueue_job(
            session, idempotency_key="fetch:fresh-high", job_type=JobType.FETCH, priority=50
        )
        # 51 points of waiting beats a 50-point head start.
        old.created_at = now - timedelta(seconds=51 * AGING_SECONDS_PER_POINT)
        fresh.created_at = now
        session.flush()
        first = claim_job(session, worker_id="w", lease_for=timedelta(minutes=1), now=now)
        assert first is not None and first.idempotency_key == "fetch:old-low"


@pytest.mark.postgres
def test_a_higher_score_still_goes_first_among_equally_old_jobs(postgres_engine) -> None:
    now = datetime(2026, 9, 30, 12, 0, tzinfo=UTC)
    with Session(postgres_engine) as session, session.begin():
        low, _ = enqueue_job(session, idempotency_key="fetch:low", job_type=JobType.FETCH)
        high, _ = enqueue_job(
            session, idempotency_key="fetch:high", job_type=JobType.FETCH, priority=40
        )
        low.created_at = high.created_at = now - timedelta(minutes=5)
        session.flush()
        first = claim_job(session, worker_id="w", lease_for=timedelta(minutes=1), now=now)
        assert first is not None and first.idempotency_key == "fetch:high"

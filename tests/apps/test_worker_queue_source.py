"""The queue adapter, against a real database.

``WorkerLoop`` is covered with a fake ``JobSource``, which is what makes the loop
testable at all. This is the layer that fake stands in for: the translation between
``packages/pipeline``'s queue functions and what the loop expects. Everything the
daemons rely on to survive unattended lives here -- a claim that carries the previous
stage's output, a lease that can be extended, a failure that retries and then stops
retrying, and a dead worker's job coming back to a live one.

Needs ``TEST_DATABASE_URL``; ``make compose-up`` starts one.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from hyena_contracts import JobStatus, JobType
from hyena_pipeline.models import Job
from hyena_pipeline.queue import claim_job, enqueue_job
from hyena_worker.loop import ClaimedJob, LeaseLost, WorkerLoop, WorkerSettings
from hyena_worker.queue_source import QueueJobSource
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session, sessionmaker

pytestmark = pytest.mark.postgres


def _sessions(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(engine, expire_on_commit=False)


def _source(engine: Engine, worker_id: str = "worker-a", seconds: int = 60) -> QueueJobSource:
    return QueueJobSource(
        sessions=_sessions(engine),
        worker_id=worker_id,
        job_types=(JobType.PREPARE,),
        lease_for=timedelta(seconds=seconds),
    )


def _enqueue(engine: Engine, *, key: str = "analyze:one", input_ref: str = '{"a":1}') -> None:
    with Session(engine) as session, session.begin():
        enqueue_job(session, idempotency_key=key, job_type=JobType.PREPARE, input_ref=input_ref)


def _job(engine: Engine) -> Job:
    with Session(engine) as session:
        job = session.scalar(select(Job))
        assert job is not None
        return job


def test_a_claim_carries_what_the_previous_stage_wrote(postgres_engine: Engine) -> None:
    """The handler is given the job's input, not just its id.

    The analysis worker reads an artifact manifest out of exactly this field, so a
    claim that dropped it would make every analysis job unrunnable.
    """

    _enqueue(postgres_engine, input_ref='{"artifact":"fixture"}')

    claimed = _source(postgres_engine).claim()

    assert isinstance(claimed, ClaimedJob)
    assert claimed.job_type == JobType.PREPARE.value
    assert claimed.input_ref == '{"artifact":"fixture"}'
    assert claimed.attempts == 1
    assert claimed.max_attempts == 3


def test_an_empty_queue_hands_back_nothing_rather_than_waiting(postgres_engine: Engine) -> None:
    assert _source(postgres_engine).claim() is None


def test_a_worker_only_claims_the_job_types_it_runs(postgres_engine: Engine) -> None:
    """Three daemons share one queue. A collect job must not reach the analysis
    worker, which has no idea what to do with it."""

    with Session(postgres_engine) as session, session.begin():
        enqueue_job(session, idempotency_key="fetch:one", job_type=JobType.FETCH)

    assert _source(postgres_engine).claim() is None


def test_renewing_extends_the_lease_the_worker_holds(postgres_engine: Engine) -> None:
    """A DAST run outlives any sensible claim, so the handler extends it mid-work."""

    _enqueue(postgres_engine)
    source = _source(postgres_engine, seconds=120)
    claimed = source.claim()
    assert claimed is not None
    before = _job(postgres_engine).lease_expires_at
    assert before is not None

    source.renew(claimed.job_id)

    after = _job(postgres_engine).lease_expires_at
    assert after is not None and after >= before


def test_finishing_records_the_output_and_releases_the_lease(postgres_engine: Engine) -> None:
    _enqueue(postgres_engine)
    source = _source(postgres_engine)
    claimed = source.claim()
    assert claimed is not None

    source.succeed(claimed.job_id, "report://one")

    job = _job(postgres_engine)
    assert job.status == JobStatus.SUCCEEDED.value
    assert job.output_ref == "report://one"
    assert job.claimed_by is None
    assert job.lease_expires_at is None


def test_a_failure_waits_and_retries_before_it_stops_retrying(postgres_engine: Engine) -> None:
    """One bad package must be retried, and then must stop costing attempts.

    Retrying forever turns a package the pipeline cannot handle into a permanently
    occupied worker.
    """

    _enqueue(postgres_engine)
    source = _source(postgres_engine)

    for attempt in range(3):
        claimed = source.claim()
        assert claimed is not None, f"attempt {attempt + 1} could not claim"
        source.fail(claimed.job_id, "prepare exploded")
        job = _job(postgres_engine)
        if attempt < 2:
            assert job.status == JobStatus.RETRY_WAIT.value
            # The retry is not available immediately; move it forward so the next
            # claim in this test can take it.
            with Session(postgres_engine) as session, session.begin():
                session.get(Job, job.id).available_at = datetime.now(UTC)  # type: ignore[union-attr]

    assert _job(postgres_engine).status == JobStatus.DEAD_LETTER.value
    assert "prepare exploded" in (_job(postgres_engine).last_error or "")


def test_reporting_on_a_job_someone_else_took_over_raises_lease_lost(
    postgres_engine: Engine,
) -> None:
    """The loop drops the outcome when this raises, which is the point.

    An expired lease is handed to another worker by ``requeue_expired_jobs``. A late
    success from the original worker would overwrite a result that is now theirs.
    """

    _enqueue(postgres_engine)
    source = _source(postgres_engine, worker_id="worker-a")
    claimed = source.claim()
    assert claimed is not None
    # Another worker takes it over, the way the reaper hands an expired lease on.
    with Session(postgres_engine) as session, session.begin():
        job = session.get(Job, claimed.job_id)
        assert job is not None
        job.claimed_by = "worker-b"

    for report in (
        lambda: source.succeed(claimed.job_id, "report://one"),
        lambda: source.fail(claimed.job_id, "boom"),
        lambda: source.renew(claimed.job_id),
    ):
        with pytest.raises(LeaseLost):
            report()


def test_a_dead_workers_job_comes_back_to_a_live_one(postgres_engine: Engine) -> None:
    """A preempted VM never reaches ``fail``; the lease expiring is what recovers it."""

    _enqueue(postgres_engine)
    started = datetime.now(UTC) - timedelta(hours=1)
    with Session(postgres_engine) as session, session.begin():
        claim_job(
            session,
            worker_id="worker-gone",
            lease_for=timedelta(seconds=10),
            job_types=[JobType.PREPARE],
            now=started,
        )

    recovered = _source(postgres_engine, worker_id="worker-b").requeue_expired()

    assert recovered == 1
    claimed = _source(postgres_engine, worker_id="worker-b").claim()
    assert claimed is not None
    assert _job(postgres_engine).claimed_by == "worker-b"


def test_the_loop_drains_the_queue_against_a_real_database(postgres_engine: Engine) -> None:
    """The loop and the adapter together, which is what actually runs in the pod."""

    for index in range(3):
        _enqueue(postgres_engine, key=f"analyze:{index}", input_ref=f'{{"n":{index}}}')
    seen: list[str] = []

    def handler(job: ClaimedJob, renew: Any) -> str | None:
        renew()
        assert job.input_ref is not None
        seen.append(job.input_ref)
        return f"report://{job.job_id}"

    loop = WorkerLoop(
        source=_source(postgres_engine),
        handler=handler,
        settings=WorkerSettings(idle_sleep_seconds=0.001, reap_every_seconds=10.0),
    )

    assert loop.run_forever(max_iterations=4) == 3
    assert sorted(seen) == ['{"n":0}', '{"n":1}', '{"n":2}']
    with Session(postgres_engine) as session:
        statuses = {job.status for job in session.scalars(select(Job))}
    assert statuses == {JobStatus.SUCCEEDED.value}

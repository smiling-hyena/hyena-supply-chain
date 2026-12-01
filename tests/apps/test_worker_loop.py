"""What the daemon loop does with a job, without a database or a queue.

``JobSource`` is the whole queue boundary, so a fake one covers the behaviour that
matters when nobody is watching: retries, lost leases, backoff, and stopping.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from uuid import UUID, uuid4

import pytest
from hyena_worker.loop import (
    ClaimedJob,
    LeaseLost,
    PermanentJobFailure,
    WorkerLoop,
    WorkerSettings,
    lease_duration,
)


def _job(job_type: str = "prepare", input_ref: str | None = "{}") -> ClaimedJob:
    return ClaimedJob(
        job_id=uuid4(), job_type=job_type, input_ref=input_ref, attempts=1, max_attempts=3
    )


@dataclass
class FakeSource:
    """A queue that hands out a fixed list of jobs and remembers what it was told."""

    jobs: list[ClaimedJob | None] = field(default_factory=list)
    succeeded: list[tuple[UUID, str | None]] = field(default_factory=list)
    failed: list[tuple[UUID, str]] = field(default_factory=list)
    permanent: list[UUID] = field(default_factory=list)
    renewed: list[UUID] = field(default_factory=list)
    postponed: list[tuple[UUID, float]] = field(default_factory=list)
    reaped: int = 0
    lose_lease_on_succeed: bool = False
    lose_lease_on_fail: bool = False

    def claim(self) -> ClaimedJob | None:
        return self.jobs.pop(0) if self.jobs else None

    def renew(self, job_id: UUID) -> None:
        self.renewed.append(job_id)

    def succeed(self, job_id: UUID, output_ref: str | None) -> None:
        if self.lose_lease_on_succeed:
            raise LeaseLost("lease expired")
        self.succeeded.append((job_id, output_ref))

    def fail(self, job_id: UUID, error: str, *, permanent: bool = False) -> None:
        if self.lose_lease_on_fail:
            raise LeaseLost("lease expired")
        self.failed.append((job_id, error))
        if permanent:
            self.permanent.append(job_id)

    def postpone(self, job_id: UUID, reason: str, delay_seconds: float) -> None:
        self.postponed.append((job_id, delay_seconds))

    def requeue_expired(self) -> int:
        self.reaped += 1
        return 0


def _fast() -> WorkerSettings:
    return WorkerSettings(idle_sleep_seconds=0.001, reap_every_seconds=0.002)


def test_a_finished_job_records_what_the_handler_produced() -> None:
    source = FakeSource(jobs=[_job()])
    loop = WorkerLoop(source=source, handler=lambda job, renew: "report://one", settings=_fast())

    finished = loop.run_forever(max_iterations=1)

    assert finished == 1
    assert source.succeeded == [(source.succeeded[0][0], "report://one")]
    assert source.failed == []


def test_a_raising_handler_becomes_a_recorded_failure_not_a_dead_daemon() -> None:
    """One bad package must not stop the pipeline for every package behind it."""

    source = FakeSource(jobs=[_job(), _job()])

    def handler(job: ClaimedJob, renew: Any) -> str | None:
        if not source.failed:
            raise RuntimeError("prepare exploded")
        return None

    loop = WorkerLoop(source=source, handler=handler, settings=_fast())
    finished = loop.run_forever(max_iterations=2)

    assert finished == 1
    assert len(source.failed) == 1
    assert "RuntimeError: prepare exploded" in source.failed[0][1]


def test_a_failure_a_retry_would_repeat_is_recorded_as_final() -> None:
    """Retrying a context overflow would hold the worker for a long time for nothing.

    A handler that can prove the next attempt fails identically says so, and the loop
    records the job as final instead of putting it back for another full analysis.
    """

    source = FakeSource(jobs=[_job()])

    def handler(job: ClaimedJob, renew: Any) -> str | None:
        raise PermanentJobFailure("does not fit the model's context")

    loop = WorkerLoop(source=source, handler=handler, settings=_fast())
    loop.run_forever(max_iterations=1)

    assert len(source.failed) == 1
    assert source.permanent == [source.failed[0][0]]


def test_an_ordinary_failure_is_still_retried() -> None:
    source = FakeSource(jobs=[_job()])

    def handler(job: ClaimedJob, renew: Any) -> str | None:
        raise RuntimeError("the sandbox hiccupped")

    loop = WorkerLoop(source=source, handler=handler, settings=_fast())
    loop.run_forever(max_iterations=1)

    assert len(source.failed) == 1
    assert source.permanent == []


def test_a_deferred_job_lets_the_loop_take_the_next_one_first() -> None:
    """The model call of job N runs while job N+1 holds the sandbox.

    The handler hands back a future; the loop claims the next job before that future
    resolves, and records both once their tails finish.
    """

    from concurrent.futures import Future

    first, second = _job(), _job()
    source = FakeSource(jobs=[first, second])
    futures: list[Future[Any]] = []
    order: list[str] = []

    def handler(job: ClaimedJob, renew: Any) -> Future[Any]:
        order.append(f"start {job.job_id}")
        future: Future[Any] = Future()
        futures.append(future)
        if len(futures) == 2:
            # The first job's tail finishes only after the second job has started.
            futures[0].set_result(lambda: "report://first")
            futures[1].set_result(lambda: "report://second")
        return future

    loop = WorkerLoop(source=source, handler=handler, settings=_fast(), max_deferred=1)
    finished = loop.run_forever(max_iterations=2)

    assert order == [f"start {first.job_id}", f"start {second.job_id}"]
    assert finished == 2
    assert source.succeeded == [
        (first.job_id, "report://first"),
        (second.job_id, "report://second"),
    ]


def test_a_deferred_permanent_failure_is_recorded_as_final() -> None:
    from concurrent.futures import Future

    source = FakeSource(jobs=[_job()])

    def handler(job: ClaimedJob, renew: Any) -> Future[Any]:
        future: Future[Any] = Future()
        future.set_exception(PermanentJobFailure("does not fit the model's context"))
        return future

    loop = WorkerLoop(source=source, handler=handler, settings=_fast())
    loop.run_forever(max_iterations=1)

    assert source.permanent == [source.failed[0][0]]
    assert source.succeeded == []


def test_stopping_still_records_a_job_whose_model_call_is_out() -> None:
    """Stopping is not killing, deferred or not."""

    import threading
    from concurrent.futures import Future

    source = FakeSource(jobs=[_job()])
    future: Future[Any] = Future()

    def handler(job: ClaimedJob, renew: Any) -> Future[Any]:
        loop.stop()
        threading.Timer(0.01, lambda: future.set_result(lambda: "report://late")).start()
        return future

    loop = WorkerLoop(source=source, handler=handler, settings=_fast())
    finished = loop.run_forever()

    assert finished == 1
    assert source.succeeded[0][1] == "report://late"


def test_a_lost_lease_is_not_reported_as_success_or_failure() -> None:
    """Another worker may already hold this job.

    ``requeue_expired_jobs`` hands an expired lease to someone else, so a late
    success from the original worker would overwrite a result that is now theirs.
    The outcome is dropped instead.
    """

    source = FakeSource(jobs=[_job()])

    def handler(job: ClaimedJob, renew: Any) -> str | None:
        raise LeaseLost("someone else has it")

    loop = WorkerLoop(source=source, handler=handler, settings=_fast())
    finished = loop.run_forever(max_iterations=1)

    assert finished == 0
    assert source.succeeded == []
    assert source.failed == []


def test_a_lease_lost_at_the_finish_line_is_not_counted_as_done() -> None:
    source = FakeSource(jobs=[_job()], lose_lease_on_succeed=True)
    loop = WorkerLoop(source=source, handler=lambda job, renew: None, settings=_fast())

    assert loop.run_forever(max_iterations=1) == 0
    assert source.succeeded == []


def test_a_lease_lost_while_reporting_a_failure_does_not_raise() -> None:
    source = FakeSource(jobs=[_job()], lose_lease_on_fail=True)

    def handler(job: ClaimedJob, renew: Any) -> str | None:
        raise RuntimeError("boom")

    loop = WorkerLoop(source=source, handler=handler, settings=_fast())

    assert loop.run_forever(max_iterations=1) == 0


def test_the_handler_can_renew_its_own_lease() -> None:
    """A DAST run outlives any sensible claim, so the handler extends it itself."""

    source = FakeSource(jobs=[_job()])
    seen: list[UUID] = []

    def handler(job: ClaimedJob, renew: Any) -> str | None:
        renew()
        seen.append(job.job_id)
        return None

    WorkerLoop(source=source, handler=handler, settings=_fast()).run_forever(max_iterations=1)

    assert source.renewed == seen


def test_an_empty_queue_backs_off_instead_of_spinning() -> None:
    """Claiming in a tight loop bills a metered pod for doing nothing."""

    source = FakeSource(jobs=[])
    waits: list[float] = []
    loop = WorkerLoop(source=source, handler=lambda job, renew: None, settings=_fast())
    original = loop._stop.wait

    def recording_wait(timeout: float | None = None) -> bool:
        waits.append(timeout or 0.0)
        return original(timeout)

    loop._stop.wait = recording_wait  # type: ignore[method-assign]
    loop.run_forever(max_iterations=3)

    assert waits == [0.001, 0.001, 0.001]


def test_expired_leases_are_reclaimed_while_the_queue_is_idle() -> None:
    source = FakeSource(jobs=[])
    loop = WorkerLoop(source=source, handler=lambda job, renew: None, settings=_fast())

    loop.run_forever(max_iterations=6)

    assert source.reaped >= 1


def test_a_failing_reaper_does_not_end_the_daemon() -> None:
    class BrokenReaper(FakeSource):
        def requeue_expired(self) -> int:
            raise RuntimeError("database is down")

    source = BrokenReaper(jobs=[])
    loop = WorkerLoop(source=source, handler=lambda job, renew: None, settings=_fast())

    assert loop.run_forever(max_iterations=6) == 0


def test_stopping_lets_the_job_in_flight_finish() -> None:
    """A DAST run killed mid-flight leaves sandbox containers running.

    So the stop signal ends the loop after the current job rather than during it.
    """

    source = FakeSource(jobs=[_job(), _job()])
    completed: list[UUID] = []

    def handler(job: ClaimedJob, renew: Any) -> str | None:
        loop.stop()
        completed.append(job.job_id)
        return None

    loop = WorkerLoop(source=source, handler=handler, settings=_fast())
    finished = loop.run_forever()

    assert len(completed) == 1
    assert finished == 1
    assert loop.stopping


def test_intervals_must_be_positive() -> None:
    with pytest.raises(ValueError, match="positive"):
        WorkerSettings(idle_sleep_seconds=0)


def test_a_lease_outlasts_the_stage_it_covers() -> None:
    settings = WorkerSettings()

    lease = lease_duration(settings, stage_timeout_seconds=180)

    assert lease.total_seconds() == 360


def test_a_pause_file_stops_new_claims_without_killing_the_daemon(tmp_path: Any) -> None:
    """Stopping the sandbox VM has to stop the worker too.

    Otherwise the queue drains at full speed into verdicts no sandbox informed, each
    marked done, with nothing saying the evidence was missing for a machine reason.
    """

    from hyena_worker.gate import PauseFile

    pause = tmp_path / "paused"
    pause.write_text("Stopped the DAST VM because of a budget alert", encoding="utf-8")
    source = FakeSource(jobs=[_job(), _job()])
    loop = WorkerLoop(
        source=source,
        handler=lambda job, renew: "done",
        settings=_fast(),
        paused=PauseFile(pause),
    )

    finished = loop.run_forever(max_iterations=3)

    assert finished == 0
    assert source.succeeded == []
    assert len(source.jobs) == 2

    pause.unlink()
    assert loop.run_forever(max_iterations=1) == 1


def test_no_pause_file_means_no_pause(tmp_path: Any) -> None:
    from hyena_worker.gate import PauseFile

    loop = WorkerLoop(
        source=FakeSource(jobs=[_job()]),
        handler=lambda job, renew: "done",
        settings=_fast(),
        paused=PauseFile(tmp_path / "absent"),
    )

    assert loop.run_forever(max_iterations=1) == 1


def test_a_halting_handler_stops_the_loop_without_failing_the_job() -> None:
    """A dead execution plane is not the package's fault.

    Recording the job as failed would spend one of its attempts on a run that never
    had a working sandbox, so the job is left for the lease to expire and requeue.
    """

    from hyena_worker.loop import HaltLoop

    def halt(job: ClaimedJob, renew: Any) -> str | None:
        raise HaltLoop("sandbox is gone")

    source = FakeSource(jobs=[_job(), _job()])
    loop = WorkerLoop(source=source, handler=halt, settings=_fast())

    finished = loop.run_forever(max_iterations=5)

    assert finished == 0
    assert source.failed == []
    assert source.succeeded == []
    assert loop.stopping is True
    assert len(source.jobs) == 1
    # Told apart from a signal or an iteration limit: the worker exits differently for it.
    assert loop.halted is True


def test_an_ordinary_stop_is_not_a_halt() -> None:
    source = FakeSource(jobs=[_job()])
    loop = WorkerLoop(source=source, handler=lambda job, renew: "ok", settings=_fast())

    loop.run_forever(max_iterations=1)

    assert loop.halted is False


def test_a_worker_over_its_memory_limit_leaves_after_the_job(monkeypatch) -> None:
    """Analysis workers that grew until OOM-killed are replaced by a fresh one."""

    from hyena_worker import loop as worker_loop

    source = FakeSource(jobs=[_job(), _job()])
    loop = WorkerLoop(
        source=source,
        handler=lambda job, renew: "report://one",
        settings=_fast(),
        recycle_rss_mb=1200,
    )
    monkeypatch.setattr(worker_loop, "resident_mb", lambda: 1300)

    finished = loop.run_forever(max_iterations=5)

    assert finished == 1  # the job it had is finished; the second is left for a fresh process
    assert len(source.succeeded) == 1


def test_a_worker_under_its_limit_or_without_one_keeps_going(monkeypatch) -> None:
    from hyena_worker import loop as worker_loop

    monkeypatch.setattr(worker_loop, "resident_mb", lambda: 1000)
    for limit in (1200, None):
        source = FakeSource(jobs=[_job(), _job()])
        loop = WorkerLoop(
            source=source,
            handler=lambda job, renew: "report://one",
            settings=_fast(),
            recycle_rss_mb=limit,
        )
        assert loop.run_forever(max_iterations=3) == 2


def test_the_recycle_limit_comes_from_the_environment(monkeypatch) -> None:
    from hyena_worker import cli

    monkeypatch.delenv("HYENA_WORKER_RECYCLE_RSS_MB", raising=False)
    assert cli._recycle_rss_mb() == cli.RECYCLE_RSS_MB_DEFAULT
    monkeypatch.setenv("HYENA_WORKER_RECYCLE_RSS_MB", "0")
    assert cli._recycle_rss_mb() is None
    monkeypatch.setenv("HYENA_WORKER_RECYCLE_RSS_MB", "900")
    assert cli._recycle_rss_mb() == 900


def test_a_postponed_job_is_given_back_and_the_loop_holds_off() -> None:
    """The model server down: no failure recorded, no attempt spent."""

    from hyena_worker.loop import PostponeJob

    first, second = _job(), _job()
    source = FakeSource(jobs=[first, second])
    handled: list[UUID] = []

    def handler(job, renew):
        handled.append(job.job_id)
        raise PostponeJob("model server unavailable", delay_seconds=0.01)

    loop = WorkerLoop(source=source, handler=handler, settings=_fast())
    loop.run_forever(max_iterations=2)

    assert source.postponed == [(first.job_id, 0.01), (second.job_id, 0.01)]
    assert source.failed == [] and source.succeeded == []
    assert not loop.halted


def test_a_postponed_deferred_job_is_given_back_too() -> None:
    from concurrent.futures import Future

    from hyena_worker.loop import PostponeJob

    job = _job()
    source = FakeSource(jobs=[job])
    future: Future = Future()
    future.set_exception(PostponeJob("model server unavailable", delay_seconds=0.01))
    loop = WorkerLoop(source=source, handler=lambda job, renew: future, settings=_fast())
    loop.run_forever(max_iterations=2)

    assert source.postponed == [(job.job_id, 0.01)]
    assert source.failed == []

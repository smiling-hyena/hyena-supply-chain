"""The claim-work-report loop the three daemons share.

Everything queue-shaped is behind ``JobSource``: the loop claims one job, hands it
to a handler, and records the outcome. That split is what makes the loop testable
without a database, and it is also the honest boundary -- the loop owns retry timing
and lease renewal, the handler owns the work.

Three properties this loop has to keep, because a daemon that runs unattended cannot
be watched into behaving:

* **A lost lease is not a failure to retry.** If the lease expired while the handler
  was working, another worker may already hold the job. Reporting success or failure
  then would overwrite that worker's result, so the outcome is dropped and the job is
  left to whoever holds it now.
* **An empty queue backs off.** Claiming in a tight loop turns an idle pipeline into
  a busy one, which on a metered CPU pod is a bill for doing nothing.
* **Stopping is not killing.** ``stop()`` lets the job in flight finish. A DAST run
  killed mid-flight leaves containers behind that keep running.
"""

from __future__ import annotations

import logging
import os
import signal
import threading
from collections import deque
from collections.abc import Callable
from concurrent.futures import Future
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Protocol
from uuid import UUID

LOGGER = logging.getLogger("hyena.worker")


class LeaseLost(RuntimeError):
    """The lease expired or was taken over while the handler was working."""


class PermanentJobFailure(RuntimeError):
    """This job failed in a way another attempt would reproduce exactly.

    Recorded as final instead of retried. The default is to retry, because most
    failures are transient; this is for the ones a handler can prove are not.
    """


class PostponeJob(RuntimeError):
    """Not this job's failure: something every job needs is unavailable right now.

    The job goes back to the queue without spending an attempt, and the loop stops
    claiming for ``delay_seconds`` -- the next job would fail the same way. Unlike
    ``HaltLoop`` the worker stays up: nothing about the sandbox needs checking again.
    """

    def __init__(self, message: str, *, delay_seconds: float) -> None:
        super().__init__(message)
        self.delay_seconds = delay_seconds


class HaltLoop(RuntimeError):
    """The handler says the plane it depends on is gone; stop claiming work.

    Distinct from an ordinary handler failure, which fails one job and moves on. This
    one stops the loop and leaves the job in flight untouched, so the lease expires
    and the job returns to the queue rather than being recorded as a package that
    failed analysis.
    """


@dataclass(frozen=True, slots=True)
class ClaimedJob:
    """What a handler needs to know about the job it was given."""

    job_id: UUID
    job_type: str
    input_ref: str | None
    attempts: int
    max_attempts: int


class JobSource(Protocol):
    """The queue, reduced to what the loop does with it."""

    def claim(self) -> ClaimedJob | None: ...

    def renew(self, job_id: UUID) -> None: ...

    def succeed(self, job_id: UUID, output_ref: str | None) -> None: ...

    def fail(self, job_id: UUID, error: str, *, permanent: bool = False) -> None: ...

    def postpone(self, job_id: UUID, reason: str, delay_seconds: float) -> None: ...

    def requeue_expired(self) -> int: ...


# What a handler returns: an optional reference to what it produced, recorded on the
# job so the next stage can find it -- or a future for that, when the handler has handed
# the slow tail of the work to another thread so the loop can start the next job.
#
# A deferred result resolves to a *finaliser*, not to the reference itself. The loop
# calls it on its own thread before recording the job, so anything the handler keeps
# across jobs -- the sandbox's failure streak, its run budget -- is only ever touched by
# one thread. The other thread does the waiting, nothing else.
Finaliser = Callable[[], str | None]
Handler = Callable[[ClaimedJob, Callable[[], None]], Future[Finaliser] | str | None]

# What `_handle` hands `_finish` when the handler deferred: nothing to record yet.
_DEFERRED = object()


def resident_mb() -> int | None:
    """This process's resident memory in MB, or None where /proc is not available."""

    try:
        with open(f"/proc/{os.getpid()}/status", encoding="ascii") as status:
            for line in status:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        return None
    return None


@dataclass
class WorkerSettings:
    idle_sleep_seconds: float = 5.0
    # How often the loop asks the queue to reclaim leases whose holder went away.
    # A preempted VM is a likely cause, so this is not an error path.
    reap_every_seconds: float = 60.0
    lease_renew_seconds: float = 30.0

    def __post_init__(self) -> None:
        if min(self.idle_sleep_seconds, self.reap_every_seconds, self.lease_renew_seconds) <= 0:
            raise ValueError("worker intervals must be positive")


@dataclass
class WorkerLoop:
    """Runs one handler against one queue until asked to stop."""

    source: JobSource
    handler: Handler
    settings: WorkerSettings = field(default_factory=WorkerSettings)
    # Asked before every claim. Returns why the worker must not take work, or None.
    paused: Callable[[], str | None] | None = None
    # How many deferred jobs may be waiting on their tail while the loop takes the next
    # one. One is the overlap that matters: the model call of job N runs while job N+1
    # holds the sandbox. More would only queue model calls behind each other.
    max_deferred: int = 1
    # Leave after a job once this process holds more than this many MB, and let the Pod
    # start a fresh one. Long-lived analysis workers can grow in memory until
    # one is OOM-killed and the VM stops answering; a fresh process gives all of it back. None never
    # recycles.
    recycle_rss_mb: int | None = None
    _stop: threading.Event = field(default_factory=threading.Event, init=False)
    # Set when a handler halted the loop because the plane it needs is gone, as opposed
    # to a signal or an iteration limit. The caller exits differently for it.
    _halted: threading.Event = field(default_factory=threading.Event, init=False)
    _deferred: deque[tuple[ClaimedJob, Future[Finaliser]]] = field(
        default_factory=deque, init=False
    )
    _pause_logged: str | None = field(default=None, init=False)
    # Set when a job was postponed: how long to hold off claiming the next one.
    _hold_off: float = field(default=0.0, init=False)

    def stop(self) -> None:
        self._stop.set()

    @property
    def halted(self) -> bool:
        return self._halted.is_set()

    @property
    def stopping(self) -> bool:
        return self._stop.is_set()

    def install_signal_handlers(self) -> None:
        """Ask for a clean stop on the signals a container runtime sends.

        SIGTERM is what a pod shutdown sends, and a job killed at an arbitrary point
        is what leaves sandbox containers running. The loop finishes the job it has.
        """

        for name in ("SIGINT", "SIGTERM"):
            received = getattr(signal, name, None)
            if received is not None:
                signal.signal(received, lambda *_: self.stop())

    def run_forever(self, *, max_iterations: int | None = None) -> int:
        """Claim and handle jobs until stopped. Returns how many jobs it finished.

        ``max_iterations`` bounds the loop for tests; a daemon leaves it unset.
        """

        finished = 0
        iterations = 0
        since_reap = 0.0
        while not self._stop.is_set():
            finished += self._settle(block=False)
            if max_iterations is not None and iterations >= max_iterations:
                break
            iterations += 1

            if since_reap >= self.settings.reap_every_seconds:
                since_reap = 0.0
                self._reap()

            if self._is_paused():
                since_reap += self.settings.idle_sleep_seconds
                self._stop.wait(self.settings.idle_sleep_seconds)
                continue

            job = self.source.claim()
            if job is None:
                since_reap += self.settings.idle_sleep_seconds
                self._stop.wait(self.settings.idle_sleep_seconds)
                continue

            if self._handle(job):
                finished += 1
            # Past the overlap budget, wait for the oldest tail before claiming again.
            while len(self._deferred) > self.max_deferred:
                finished += self._settle_one()
            if self._hold_off > 0:
                wait, self._hold_off = self._hold_off, 0.0
                finished += self._settle(block=True)
                since_reap += wait
                self._stop.wait(wait)
            if self._should_recycle():
                break
        # Stopping is not killing: a job whose model call is out still gets its answer
        # recorded, rather than being left to a lease expiry and a second analysis.
        finished += self._settle(block=True)
        return finished

    def _should_recycle(self) -> bool:
        if self.recycle_rss_mb is None:
            return False
        rss = resident_mb()
        if rss is None or rss <= self.recycle_rss_mb:
            return False
        LOGGER.warning(
            "recycling: %d MB resident is over %d MB; leaving for a fresh process",
            rss,
            self.recycle_rss_mb,
        )
        return True

    def _settle(self, *, block: bool) -> int:
        settled = 0
        while self._deferred and (block or self._deferred[0][1].done()):
            settled += self._settle_one()
        return settled

    def _settle_one(self) -> int:
        job, future = self._deferred.popleft()
        return 1 if self._finish(job, lambda: future.result()()) else 0

    def _is_paused(self) -> bool:
        """Idle instead of claiming while something says the plane is not ready.

        Logged on the edges only: a paused worker is checked every few seconds, and a
        line each time buries whatever is worth reading in the log.
        """

        reason = self.paused() if self.paused is not None else None
        if reason and reason != self._pause_logged:
            LOGGER.warning("not claiming work: %s", reason)
            self._pause_logged = reason
        elif reason is None and self._pause_logged is not None:
            LOGGER.info("resuming: the pause was lifted")
            self._pause_logged = None
        return reason is not None

    def _reap(self) -> None:
        try:
            recovered = self.source.requeue_expired()
        except Exception:
            LOGGER.exception("could not requeue expired leases")
            return
        if recovered:
            LOGGER.warning("requeued %d job(s) whose lease expired", recovered)

    def _handle(self, job: ClaimedJob) -> bool:
        def renew() -> None:
            self.source.renew(job.job_id)

        def produce() -> object:
            outcome = self.handler(job, renew)
            if isinstance(outcome, Future):
                self._deferred.append((job, outcome))
                return _DEFERRED
            return outcome

        return self._finish(job, produce)

    def _finish(self, job: ClaimedJob, produce: Callable[[], object]) -> bool:
        """Run ``produce`` and record what came of it: done, failed, or dropped.

        One path for both an immediate result and a deferred one resolving later, so a
        lost lease, a halt or a permanent failure means the same thing either way.
        """

        try:
            output_ref = produce()
        except HaltLoop as halt:
            # Not this job's fault. Recording it as failed would spend an attempt on a
            # package that was never given a working sandbox.
            LOGGER.error("stopping: %s", halt)
            self._halted.set()
            self.stop()
            return False
        except LeaseLost:
            # Another worker owns this job now. Saying anything about it would
            # overwrite their result with ours.
            LOGGER.warning("lease lost while handling %s; leaving the job alone", job.job_id)
            return False
        except PostponeJob as postponed:
            LOGGER.error(
                "job %s postponed %.0fs without spending an attempt: %s",
                job.job_id,
                postponed.delay_seconds,
                postponed,
            )
            try:
                self.source.postpone(job.job_id, str(postponed), postponed.delay_seconds)
            except LeaseLost:
                LOGGER.warning("lease lost before %s could be postponed", job.job_id)
            self._hold_off = max(self._hold_off, postponed.delay_seconds)
            return False
        except PermanentJobFailure as error:
            LOGGER.error("job %s failed permanently: %s", job.job_id, error)
            self._report_failure(job, f"{type(error).__name__}: {error}", permanent=True)
            return False
        except Exception as error:
            LOGGER.exception("job %s failed", job.job_id)
            self._report_failure(job, f"{type(error).__name__}: {error}")
            return False
        if output_ref is _DEFERRED:
            return False
        return self._record(job, output_ref if isinstance(output_ref, str) else None)

    def _record(self, job: ClaimedJob, output_ref: str | None) -> bool:
        try:
            self.source.succeed(job.job_id, output_ref)
        except LeaseLost:
            LOGGER.warning("lease lost before %s could be recorded as done", job.job_id)
            return False
        return True

    def _report_failure(self, job: ClaimedJob, reason: str, *, permanent: bool = False) -> None:
        try:
            self.source.fail(job.job_id, reason, permanent=permanent)
        except LeaseLost:
            LOGGER.warning("lease lost before %s could be recorded as failed", job.job_id)


def lease_duration(settings: WorkerSettings, *, stage_timeout_seconds: float) -> timedelta:
    """A lease long enough for the stage, with room for one renewal to be late.

    Too short and a slow-but-healthy DAST run gets taken away from the worker that is
    still doing it; too long and a dead worker holds the job until the lease expires.
    """

    return timedelta(seconds=max(stage_timeout_seconds, settings.lease_renew_seconds) * 2)

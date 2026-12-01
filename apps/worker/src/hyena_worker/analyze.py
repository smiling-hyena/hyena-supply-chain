"""The analysis worker: one collected artifact in, one report on disk out.

The stages themselves are ``hyena_orchestrator.analyze_artifact``, unchanged. What
this adds is the queue around it and where the report lands, so the dashboard reads
the same directory a batch run would have written.

The lease is renewed before the stages start, because a DAST run is minutes long and
the claim may already be old by the time this handler is called.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from concurrent.futures import Executor, Future
from dataclasses import dataclass, field, replace
from pathlib import Path

from hyena_contracts import AnalysisReport, ArtifactManifest, PreparedArtifact, StageOutcome
from hyena_contracts.io import dump_model
from hyena_dast import DastExecutor, DastRuntimeConfig
from hyena_dast.plane import DastPlane, RunBudgetExhausted
from hyena_llm import LocalLlmContextOverflowError, LocalLlmUnavailableError
from hyena_orchestrator import (
    AnalysisInProgress,
    SastFailed,
    analyze_artifact,
    finish_analysis,
    start_analysis,
)
from hyena_pipeline import ArtifactStore
from hyena_preparer import ArchiveRejected, adopt_extracted_artifact, prepare_artifact

from hyena_worker.ingest import ADOPTION_KEY
from hyena_worker.loop import ClaimedJob, HaltLoop, PermanentJobFailure, PostponeJob
from hyena_worker.refused import refused_report

# How many analyses may fail their DAST stage in a row before the worker treats the
# sandbox as gone rather than the packages as awkward. Individual failures are normal
# -- a few in a thousand -- but they are scattered. A run of them is a machine.
DEFAULT_DAST_FAILURE_LIMIT = 5


class AnalyzeInputError(ValueError):
    """The queued job did not carry an artifact manifest."""


class DastPlaneUnavailable(HaltLoop):
    """Too many analyses in a row lost their DAST stage. Stop draining the queue."""


# How long a worker holds off after the model server did not answer. Each try costs a
# package's preparation, SAST and sandbox run before the model call fails, so not often.
LLM_UNAVAILABLE_HOLD_SECONDS = 300.0


class LlmUnavailable(PostponeJob):
    """The model server is not answering. Give the job back with its attempt and wait.

    The queue's stall alert (prune, 30 minutes with work waiting and no new report) is
    what tells a person; this only keeps the jobs.
    """


class DastBudgetSpent(HaltLoop):
    """The approved number of sandbox runs is used up.

    Stopping rather than continuing without DAST: a queue drained with the sandbox
    switched off produces verdicts that look like every other verdict and were reached
    without the observations the approved run count was granted for. Renewing the budget
    is a person's decision.
    """


@dataclass(slots=True)
class _ConsecutiveFailures:
    """Mutable counter kept outside the frozen handler."""

    count: int = 0


@dataclass(frozen=True, slots=True)
class AnalyzeHandler:
    prepared_root: Path
    reports_root: Path
    store: ArtifactStore
    # One of two ways to give this handler a sandbox. ``dast_plane`` is the operational
    # one: it picks the executor and the safety profile per package, because the queue
    # decides the ecosystem and npm and PyPI are not interchangeable. ``dast_config``
    # and ``dast_executor`` stay for callers that already hold one pair -- tests, and
    # single-ecosystem runs.
    dast_plane: DastPlane | None = None
    dast_config: DastRuntimeConfig | None = None
    dast_executor: DastExecutor | None = None
    # 0 disables the check. Keep it on wherever DAST is expected to run: without it a
    # stopped sandbox turns into a queue of verdicts no sandbox informed.
    dast_failure_limit: int = DEFAULT_DAST_FAILURE_LIMIT
    # The ``data/`` boundary an adopted extraction must sit below. Required for the
    # packages a research dataset ships as password-protected archives: the preparer
    # cannot open those, so a validated extraction travels with them and is adopted.
    # Without this the handler prepares normally, which is right for everything else.
    data_root: Path | None = None
    # Where the model call goes while the loop starts the next package's sandbox run.
    # The sandbox run is the slow stage, so overlapping the model call with the next run
    # hides most of its latency. None keeps the one-package-at-a-time path.
    llm_executor: Executor | None = None
    _dast_failures: _ConsecutiveFailures = field(default_factory=_ConsecutiveFailures)

    def __call__(
        self, job: ClaimedJob, renew: Callable[[], None]
    ) -> str | Future[Callable[[], str | None]] | None:
        manifest = _parse(job.input_ref)
        renew()
        config, executor = self._dast_for(manifest)
        if self.llm_executor is not None:
            try:
                in_progress = start_analysis(
                    manifest,
                    self.prepared_root,
                    artifact_store=self.store,
                    dast_config=config,
                    dast_executor=executor,
                    preparer=self._prepare,
                )
            except SastFailed as error:
                raise self._sast_refusal(manifest, job, error) from error
            return self.llm_executor.submit(self._model_half, manifest, in_progress)
        try:
            report = analyze_artifact(
                manifest,
                self.prepared_root,
                artifact_store=self.store,
                dast_config=config,
                dast_executor=executor,
                preparer=self._prepare,
            )
        except SastFailed as error:
            raise self._sast_refusal(manifest, job, error) from error
        except LocalLlmUnavailableError as error:
            raise LlmUnavailable(
                f"model server unavailable: {error}", delay_seconds=LLM_UNAVAILABLE_HOLD_SECONDS
            ) from error
        except LocalLlmContextOverflowError as error:
            # The client already shrank the input as far as it will go. Another attempt
            # would re-run preparation, SAST and the sandbox only to be refused again.
            raise PermanentJobFailure(
                f"{manifest.package.name}@{manifest.package.version} does not fit the "
                f"model's context even at the smallest input: {error}"
            ) from error
        if self.dast_plane is not None:
            self.dast_plane.note_outcome(
                report.dast_signals.producer.name, report.dast_signals.outcome
            )
        self._check_dast_plane(report)
        return str(self._write(report))

    def _sast_refusal(
        self, manifest: ArtifactManifest, job: ClaimedJob, error: SastFailed
    ) -> Exception:
        """Record a package the static scan could not read, and say whether to retry.

        A package with no readable ``package.json`` fails identically on the same bytes,
        so it is refused at once, with a report, like an archive the preparer rejects.
        Any other scan failure may be the machine's, so it keeps its retries and is only
        written down on the last one -- either way it no longer ends as a dead letter
        nobody can see.
        """

        detail = _without_local_paths(str(error))
        deterministic = any(
            marker in detail
            for marker in ("package.json not found", "package.json is not valid JSON")
        )
        if deterministic or job.attempts >= job.max_attempts:
            self._write(
                refused_report(
                    manifest,
                    stage="sast",
                    refusal="no_package_manifest" if deterministic else "sast_failed",
                    detail=detail,
                )
            )
            return PermanentJobFailure(f"SastFailed: {detail}")
        return error

    def _prepare(self, manifest: ArtifactManifest, prepared_root: Path) -> PreparedArtifact:
        """Unpack the archive, or adopt the extraction that came with it.

        An artifact carries the adoption record only when the bytes cannot be opened
        here -- a research dataset's password-protected archive. The record names the
        tree and the inventory a trusted boundary already validated, and the preparer
        rechecks both against the archive digest and the approved ``data/`` boundary
        before it returns anything, so adopting is not taking the record's word for it.
        """

        adoption = manifest.metadata.get(ADOPTION_KEY)
        if not isinstance(adoption, dict):
            try:
                return prepare_artifact(manifest, prepared_root, store=self.store)
            except ArchiveRejected as error:
                # The verified bytes decided it, and the next attempt reads the same
                # bytes, so retrying only wastes attempts.
                #
                # A report is written first. Without one the package left no trace but a
                # job row -- no dashboard list, no aggregate, no review queue -- and
                # refusals went unseen that way. The job
                # still fails permanently; this is the record, not a retry.
                self._write(
                    refused_report(
                        manifest,
                        stage="prepare",
                        refusal="archive_rejected",
                        detail=str(error),
                    )
                )
                raise PermanentJobFailure(f"ArchiveRejected: {error}") from error
        if self.data_root is None:
            # Refusing rather than falling back: preparing these bytes fails on an
            # encrypted archive, and a queue full of "cannot open" is a worse answer
            # than one that says the deployment was configured without a data root.
            raise AnalyzeInputError(
                f"{manifest.package.name} supplied an extraction tree to adopt but there is no "
                f"data_root"
            )
        return adopt_extracted_artifact(
            manifest,
            Path(str(adoption["root"])),
            store=self.store,
            data_root=self.data_root,
            expected_files={
                str(path): int(size) for path, size in dict(adoption["inventory"]).items()
            },
        )

    def _model_half(
        self, manifest: ArtifactManifest, in_progress: AnalysisInProgress
    ) -> Callable[[], str | None]:
        """Runs off the loop thread: the model call and the report, nothing shared.

        Returns the finaliser the loop runs on its own thread, which is where the
        sandbox failure streak and the report file are handled -- the same order as the
        immediate path, so a halt still leaves the job unrecorded.
        """

        try:
            report = finish_analysis(in_progress)
        except LocalLlmUnavailableError as error:
            raise LlmUnavailable(
                f"model server unavailable: {error}", delay_seconds=LLM_UNAVAILABLE_HOLD_SECONDS
            ) from error
        except LocalLlmContextOverflowError as error:
            raise PermanentJobFailure(
                f"{manifest.package.name}@{manifest.package.version} does not fit the "
                f"model's context even at the smallest input: {error}"
            ) from error

        def finalise() -> str | None:
            if self.dast_plane is not None:
                self.dast_plane.note_outcome(
                    report.dast_signals.producer.name, report.dast_signals.outcome
                )
            self._check_dast_plane(report)
            return str(self._write(report))

        return finalise

    def _dast_for(
        self, manifest: ArtifactManifest
    ) -> tuple[DastRuntimeConfig | None, DastExecutor | None]:
        """The sandbox for this package's ecosystem, or the fixed pair when there is one."""

        if self.dast_plane is None:
            return self.dast_config, self.dast_executor
        try:
            config, executor = self.dast_plane.for_ecosystem(manifest.package.ecosystem)
        except RunBudgetExhausted as error:
            raise DastBudgetSpent(str(error)) from error
        return _per_artifact(config, manifest), executor

    def _check_dast_plane(self, report: AnalysisReport) -> None:
        """Count DAST stages that failed in a row, and stop when it looks like the VM.

        ``SKIPPED`` neither counts nor clears: the stage was never attempted, so it
        says nothing about whether the sandbox is reachable. ``UNSUPPORTED`` is the same:
        a Windows-only PyPI artifact with the Windows runtime switched off comes back
        UNSUPPORTED without touching the VM, and a run of those must not stop the
        worker as if the sandbox were down. Anything that produced observations --
        including ``PARTIAL`` -- clears the count, because the machine answered.
        """

        if self.dast_failure_limit <= 0:
            return
        outcome = report.dast_signals.outcome
        if outcome in (StageOutcome.SKIPPED, StageOutcome.UNSUPPORTED):
            return
        if outcome != StageOutcome.FAILED:
            self._dast_failures.count = 0
            return
        self._dast_failures.count += 1
        if self._dast_failures.count >= self.dast_failure_limit:
            raise DastPlaneUnavailable(
                f"The DAST stage failed {self._dast_failures.count} consecutive times. "
                f"Continuing while the sandbox is down piles up verdicts without observations. "
                f"Last error: {report.dast_signals.error or 'none recorded'}"
            )

    def _write(self, report: AnalysisReport) -> Path:
        self.reports_root.mkdir(parents=True, exist_ok=True)
        # Named by report id rather than by package: two versions of one package are
        # two reports, and a name a package chose is not a filename this side trusts.
        destination = self.reports_root / f"{report.report_id}.json"
        dump_model(destination, report)
        return destination


_LOCAL_PATH = re.compile(r"(?<=\s)(?:/|[A-Za-z]:[\\/])\S+")


def _without_local_paths(message: str) -> str:
    """Where this deployment unpacked the archive is not part of the record."""

    return _LOCAL_PATH.sub("<archive>", message)


def _per_artifact(
    config: DastRuntimeConfig | None, manifest: ArtifactManifest
) -> DastRuntimeConfig | None:
    """The sandbox work root narrowed to one artifact.

    Every run used to leave its sample copy, repacked tarball, raw logs and packet
    capture side by side in one shared tree, keyed by names nothing else knew -- an npm
    log directory is named after run.sh's own run id. A 24-hour deployment has to delete
    those by what the verdict was, so each analysis gets its own directory named after
    the artifact, which the report carries.

    The directory is created here, by the code that chose it. Nothing downstream did,
    and one of the two PyPI paths needs it to exist: a wheel has no source tree to
    repack, so it stages the artifact bytes through
    ``storage.stage_artifact_reference``, which resolves the work root with
    ``strict=True`` and refuses a root that is not there. The sdist path only worked by
    accident -- ``_build_pypi_sdist_tarball`` creates the parent of the tarball it is
    about to write. Without the directory, wheels often recorded no observation at all.

    ``strict=True`` stays where it is. Refusing a work root that does not exist is what
    keeps a staging copy from landing somewhere nobody chose; the composition root that
    picked the directory is the right place to make it.
    """

    if config is None or config.work_root is None:
        return config
    work_root = config.work_root / str(manifest.artifact_id)
    work_root.mkdir(parents=True, exist_ok=True)
    return replace(config, work_root=work_root)


def _parse(input_ref: str | None) -> ArtifactManifest:
    if not input_ref:
        raise AnalyzeInputError("analysis job carries no artifact manifest")
    try:
        return ArtifactManifest.model_validate_json(input_ref)
    except ValueError as error:
        raise AnalyzeInputError("analysis job input is not an artifact manifest") from error

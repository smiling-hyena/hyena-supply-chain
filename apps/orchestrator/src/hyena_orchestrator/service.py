"""Public-API-only composition of the Hyena analysis stages."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, replace
from pathlib import Path
from time import perf_counter

from hyena_contracts import (
    AnalysisReport,
    ArtifactManifest,
    DastInput,
    LlmInput,
    PipelineStage,
    PreparedArtifact,
    SignalBundle,
    StageOutcome,
)
from hyena_dast import DastExecutor, DastRuntimeConfig
from hyena_dast import analyze as run_dast
from hyena_llm import apply_verified_adjudication_with_records, decide_raw
from hyena_pipeline import ArtifactStore, require_transition
from hyena_preparer import PreparationError, prepare_artifact
from hyena_reporter import build_report
from hyena_sast import analyze as run_sast
from pydantic import ValidationError


def _timed[ResultT](
    name: str, timings: dict[str, float], operation: Callable[[], ResultT]
) -> ResultT:
    started = perf_counter()
    try:
        return operation()
    finally:
        timings[name] = perf_counter() - started


@dataclass(frozen=True)
class _Upstream:
    """The VM/CPU-bound half of one analysis: everything up to the LLM call.

    Carrying the stage and the partially-filled timings lets the LLM-bound half
    run on a different thread without either half sharing mutable state with the
    next artifact's upstream.
    """

    llm_input: LlmInput
    stage: PipelineStage
    timings: dict[str, float]


def _with_artifact_store(
    dast_config: DastRuntimeConfig | None, artifact_store: ArtifactStore
) -> DastRuntimeConfig | None:
    """Give the DAST config the same store the rest of the pipeline is reading.

    A real executor stages the artifact out of the store before the sandbox sees it,
    so a config without one fails at that step with ``DAST requires an injected
    private artifact store``. Every caller already hands this function's caller a
    store; requiring them to repeat it on the config only meant the omission showed
    up as a per-artifact DAST failure. A config that names its own store keeps it.
    """

    if dast_config is None or dast_config.artifact_store is not None:
        return dast_config
    return replace(dast_config, artifact_store=artifact_store)


# How an artifact becomes a prepared tree. The default unpacks the archive; a cycle
# replaying a research dataset adopts an extraction a trusted boundary already validated.
Preparer = Callable[[ArtifactManifest, Path], PreparedArtifact]


def _default_preparer(artifact_store: ArtifactStore) -> Preparer:
    return lambda artifact, prepared_root: prepare_artifact(
        artifact, prepared_root, store=artifact_store
    )


class SastFailed(RuntimeError):
    """The static scan could not read the package, so nothing after it can run.

    Raised before the sandbox: the model input refuses a SAST bundle that did not
    succeed, and running the sandbox first would let the job spend
    three attempts failing the same way and be dead-lettered with no report (for example
    a tarball with no ``package.json`` anywhere).
    """

    def __init__(self, bundle: SignalBundle) -> None:
        super().__init__(bundle.error or "SAST failed")
        self.bundle = bundle


def _run_upstream(
    artifact: ArtifactManifest,
    prepared_root: Path,
    *,
    artifact_store: ArtifactStore,
    dast_config: DastRuntimeConfig | None,
    dast_executor: DastExecutor | None,
    preparer: Preparer | None = None,
) -> _Upstream:
    timings: dict[str, float] = {}
    stage = PipelineStage.COLLECTED
    stage = require_transition(stage, PipelineStage.SAST_PENDING)
    prepare = preparer or _default_preparer(artifact_store)
    prepared = _timed("prepare", timings, lambda: prepare(artifact, prepared_root))
    sast = _timed("sast", timings, lambda: run_sast(prepared))
    if sast.outcome is StageOutcome.FAILED:
        raise SastFailed(sast)
    stage = require_transition(stage, PipelineStage.SAST_COMPLETE)
    stage = require_transition(stage, PipelineStage.DAST_PENDING)
    dast = _timed(
        "dast",
        timings,
        lambda: run_dast(
            DastInput(prepared_artifact=prepared, sast_signals=sast),
            _with_artifact_store(dast_config, artifact_store),
            executor=dast_executor,
        ),
    )
    dast_stage = {
        "skipped": PipelineStage.DAST_SKIPPED,
        "blocked": PipelineStage.DAST_BLOCKED,
    }.get(dast.outcome.value, PipelineStage.DAST_COMPLETE)
    stage = require_transition(stage, dast_stage)
    stage = require_transition(stage, PipelineStage.LLM_PENDING)
    llm_input = LlmInput(artifact=artifact, sast_signals=sast, dast_signals=dast)
    return _Upstream(llm_input=llm_input, stage=stage, timings=timings)


def _run_downstream(upstream: _Upstream) -> AnalysisReport:
    """The LLM/network-bound half: model call, adjudication, report.

    Reads nothing shared with other artifacts, so it is safe to run on a worker
    thread while the next artifact's upstream occupies the analysis VM.
    """

    llm_input = upstream.llm_input
    timings = upstream.timings
    stage = upstream.stage
    raw = _timed("llm", timings, lambda: decide_raw(llm_input))
    final, adjudication_records = _timed(
        "adjudication",
        timings,
        lambda: apply_verified_adjudication_with_records(llm_input, raw),
    )
    stage = require_transition(stage, PipelineStage.LLM_COMPLETE)
    report = _timed(
        "reporter",
        timings,
        lambda: build_report(
            llm_input,
            raw,
            final,
            stage_timings_seconds=timings,
            adjudication_records=adjudication_records,
        ),
    )
    require_transition(stage, PipelineStage.REPORTED)
    return report.model_copy(
        update={
            "stage_timings_seconds": timings.copy(),
            "total_processing_seconds": sum(timings.values()),
        }
    )


def analyze_artifact(
    artifact: ArtifactManifest,
    prepared_root: Path,
    *,
    artifact_store: ArtifactStore,
    dast_config: DastRuntimeConfig | None = None,
    dast_executor: DastExecutor | None = None,
    preparer: Preparer | None = None,
) -> AnalysisReport:
    """Analyze one already-collected artifact without hiding skipped stages.

    ``preparer`` exists because not every kept artifact can be opened here. A research
    dataset ships its packages as password-protected archives; the bytes are the sample
    and are kept as they arrived, but the preparer cannot unpack them. Those cycles adopt
    an extraction a trusted boundary already made and validated, so the caller supplies
    the step rather than this module growing a second way to open a package.
    """

    upstream = _run_upstream(
        artifact,
        prepared_root,
        artifact_store=artifact_store,
        dast_config=dast_config,
        dast_executor=dast_executor,
        preparer=preparer,
    )
    return _run_downstream(upstream)


AnalysisInProgress = _Upstream


def start_analysis(
    artifact: ArtifactManifest,
    prepared_root: Path,
    *,
    artifact_store: ArtifactStore,
    dast_config: DastRuntimeConfig | None = None,
    dast_executor: DastExecutor | None = None,
    preparer: Preparer | None = None,
) -> AnalysisInProgress:
    """The sandbox-bound half of one analysis: preparation, SAST and DAST.

    Split out so a caller with one sandbox can start the next package's DAST while this
    one's model call is still out -- the same overlap ``analyze_batch`` gets, for a
    caller that takes packages one at a time from a queue. The two halves share nothing
    mutable, which is what makes the overlap safe.
    """

    return _run_upstream(
        artifact,
        prepared_root,
        artifact_store=artifact_store,
        dast_config=dast_config,
        dast_executor=dast_executor,
        preparer=preparer,
    )


def finish_analysis(in_progress: AnalysisInProgress) -> AnalysisReport:
    """The model-bound half: the LLM call, verified adjudication and the report."""

    return _run_downstream(in_progress)


def analyze_batch(
    items: Iterable[tuple[ArtifactManifest, Path]],
    *,
    artifact_store: ArtifactStore,
    dast_config: DastRuntimeConfig | None = None,
    dast_executor: DastExecutor | None = None,
    llm_workers: int = 2,
    on_failure: Callable[[ArtifactManifest, str], None] | None = None,
    preparer: Preparer | None = None,
) -> Iterator[AnalysisReport]:
    """Analyze many artifacts, overlapping each LLM call with the next DAST run.

    Run strictly one after another per artifact, DAST and LLM dominate the wall-clock.
    DAST is bound to a single analysis VM and stays serial; the LLM call is host/network-bound and
    independent, so running
    artifact N's LLM half on a worker thread while artifact N+1's DAST occupies
    the VM hides almost all of the LLM cost behind DAST. Per-stage timings stay
    each stage's own duration; only the batch's wall-clock shrinks.

    Reports are yielded in input order. ``llm_workers`` defaults to 2, matching
    the local server's supported concurrency (docs/llm-evaluation-preparation.md);
    1 restores fully sequential behavior. Upstream (DAST) runs on the calling
    thread, so in-flight LLM work is naturally bounded by DAST being the
    bottleneck; a small queue cap guards the reverse case.

    ``on_failure`` decides what an artifact that cannot reach a report does to the
    rest of the batch. Some artifacts genuinely cannot: an archive the preparer
    refuses to unpack has no SAST bundle, and ``LlmInput`` rejects a bundle that did
    not succeed, deliberately -- the model must not be asked about a package nobody
    could open. Without a handler that artifact's exception ends the run, which
    means one nested npm tarball aborts analysis and the remaining artifacts are never
    looked at. With a handler the artifact
    is reported to the caller and skipped, and the batch continues. It is skipped,
    never silently: the caller is told which artifact and why, and no report is
    emitted for it, so nothing counts it as analyzed.
    """

    if llm_workers < 1:
        raise ValueError("llm_workers must be at least 1")

    max_in_flight = max(2, llm_workers * 2)
    with ThreadPoolExecutor(max_workers=llm_workers, thread_name_prefix="hyena-llm") as pool:
        pending: deque[Future[AnalysisReport]] = deque()
        for artifact, prepared_root in items:
            try:
                upstream = _run_upstream(
                    artifact,
                    prepared_root,
                    artifact_store=artifact_store,
                    dast_config=dast_config,
                    dast_executor=dast_executor,
                    preparer=preparer,
                )
            except (PreparationError, OSError, ValidationError, SastFailed) as error:
                if on_failure is None:
                    raise
                on_failure(artifact, f"{type(error).__name__}: {error}")
                continue
            pending.append(pool.submit(_run_downstream, upstream))
            # Keep results in order and bound memory: drain the oldest once the
            # queue is full. DAST is the bottleneck, so this rarely blocks.
            while len(pending) >= max_in_flight:
                yield pending.popleft().result()
        while pending:
            yield pending.popleft().result()

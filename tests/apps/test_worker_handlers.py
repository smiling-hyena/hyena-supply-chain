"""The collect and analysis handlers, and what the poller puts on the queue.

Nothing here reaches a registry: discovery and version resolution are injected, and
the fetch transport is a fake. That is the same boundary the production wiring uses,
so these cover the handler rather than a stub of it.
"""

from __future__ import annotations

import dataclasses
import json
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from hyena_collector import ArtifactTooLarge, CollectorSafetyError
from hyena_contracts import (
    AnalysisReport,
    ArtifactManifest,
    ArtifactStatus,
    Ecosystem,
    JobType,
    PackageRef,
    SignalSeverity,
    StageOutcome,
    VerdictLabel,
)
from hyena_dast.plane import NPM_EXECUTOR_NAME, PYPI_EXECUTOR_NAME, DastPlane
from hyena_dast.safety import DastSafetyProfile
from hyena_preparer import ArchiveRejected
from hyena_worker.analyze import (
    AnalyzeHandler,
    AnalyzeInputError,
    DastBudgetSpent,
    DastPlaneUnavailable,
)
from hyena_worker.collect import CollectHandler, CollectInputError, ResolvedArtifact, _parse
from hyena_worker.loop import ClaimedJob, PermanentJobFailure
from hyena_worker.poller import DiscoveredTarget, Poller, enqueue_targets


def _target(name: str = "left-pad", score: int | None = 70) -> DiscoveredTarget:
    return DiscoveredTarget(
        ecosystem=Ecosystem.NPM,
        name=name,
        version="1.0.0",
        source_event_id=f"npm:{name}:1.0.0",
        source_position="1234",
        metadata_risk_score=score,
        priority_reasons=("new-maintainer",),
        priority_details={
            "schema_version": 1,
            "package_name": name,
            "package_version": "1.0.0",
            "items": [{"rule": "publisher_changed", "before": "alice", "after": "bob"}],
        },
    )


class _RecordingSession:
    """Captures the enqueue calls a poller pass makes."""

    def __init__(self, existing: set[str] | None = None) -> None:
        self.calls: list[dict[str, Any]] = []
        self._existing = existing or set()

    def __enter__(self) -> _RecordingSession:
        return self

    def __exit__(self, *_: object) -> None:
        return None

    def begin(self) -> _RecordingSession:
        return self


def _patched_enqueue(session: _RecordingSession):
    def enqueue_job(_session: Any, **kwargs: Any) -> tuple[object, bool]:
        session.calls.append(kwargs)
        return object(), kwargs["idempotency_key"] not in session._existing

    return enqueue_job


def test_a_replayed_feed_entry_does_not_become_a_second_download(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """npm resumes from a sequence and PyPI has no position at all.

    The same version therefore arrives more than once, and the idempotency key is the
    package version so the replay costs a queue lookup rather than a fetch.
    """

    from hyena_worker import poller as poller_module

    session = _RecordingSession(existing={"fetch:npm:left-pad:1.0.0"})
    monkeypatch.setattr(poller_module, "enqueue_job", _patched_enqueue(session))

    enqueued, duplicates = enqueue_targets(
        session,  # type: ignore[arg-type]
        [_target(), _target(name="other")],
    )

    assert (enqueued, duplicates) == (1, 1)


def test_the_queue_carries_the_risk_score_as_priority_not_as_evidence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The score decides what is looked at first, and stops there.

    No analysis stage reads it: it reaches the queue as a priority and reaches the
    manifest as a recorded reason, never as a signal.
    """

    from hyena_worker import poller as poller_module

    session = _RecordingSession()
    monkeypatch.setattr(poller_module, "enqueue_job", _patched_enqueue(session))

    enqueue_targets(session, [_target(score=70)])  # type: ignore[arg-type]

    call = session.calls[0]
    assert call["priority"] == 70
    assert call["job_type"] is JobType.FETCH
    payload = json.loads(call["input_ref"])
    assert payload["metadata_risk_score"] == 70
    assert payload["priority_reasons"] == ["new-maintainer"]
    from hyena_worker.collect import _priority_metadata

    assert _priority_metadata(payload)["collector_priority_details"] == _target().priority_details
    assert _priority_metadata({**payload, "version": "other"}) == {}


def test_an_unscored_target_is_queued_at_the_bottom(monkeypatch: pytest.MonkeyPatch) -> None:
    from hyena_worker import poller as poller_module

    session = _RecordingSession()
    monkeypatch.setattr(poller_module, "enqueue_job", _patched_enqueue(session))

    enqueue_targets(session, [_target(score=None)])  # type: ignore[arg-type]

    assert session.calls[0]["priority"] == 0


def test_the_poller_reads_the_feeds_it_was_given_and_nothing_else(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from hyena_worker import poller as poller_module

    session = _RecordingSession()
    monkeypatch.setattr(poller_module, "enqueue_job", _patched_enqueue(session))

    class Source:
        def __init__(self) -> None:
            self.polls = 0

        def poll(self) -> list[DiscoveredTarget]:
            self.polls += 1
            return [_target()]

    source = Source()
    enqueued, _ = Poller(sessions=lambda: session, source=source).poll_once()  # type: ignore[arg-type]

    assert source.polls == 1
    assert enqueued == 1


@pytest.mark.parametrize(
    "input_ref",
    [
        None,
        "",
        "not json",
        json.dumps(["a list"]),
        json.dumps({"name": "left-pad", "version": "1.0.0", "source_event_id": "x"}),
        json.dumps(
            {
                "ecosystem": "cargo",
                "name": "left-pad",
                "version": "1.0.0",
                "source_event_id": "x",
            }
        ),
    ],
)
def test_a_fetch_job_that_does_not_name_a_package_is_refused(input_ref: str | None) -> None:
    """A malformed job must fail as a job, not download something unintended."""

    with pytest.raises(CollectInputError):
        _parse(input_ref)


def test_a_well_formed_fetch_job_keeps_its_ecosystem_as_an_enum() -> None:
    parsed = _parse(
        json.dumps(
            {
                "ecosystem": "npm",
                "name": "left-pad",
                "version": "1.0.0",
                "source_event_id": "npm:left-pad:1.0.0",
            }
        )
    )

    assert parsed["ecosystem"] is Ecosystem.NPM


def test_an_analysis_job_without_a_manifest_is_refused(tmp_path: Path) -> None:
    handler = AnalyzeHandler(
        prepared_root=tmp_path / "prepared",
        reports_root=tmp_path / "reports",
        store=object(),  # type: ignore[arg-type]
    )
    job = ClaimedJob(job_id=uuid4(), job_type="prepare", input_ref=None, attempts=1, max_attempts=3)

    with pytest.raises(AnalyzeInputError):
        handler(job, lambda: None)


def test_an_analysis_job_with_a_non_manifest_body_is_refused(tmp_path: Path) -> None:
    handler = AnalyzeHandler(
        prepared_root=tmp_path / "prepared",
        reports_root=tmp_path / "reports",
        store=object(),  # type: ignore[arg-type]
    )
    job = ClaimedJob(
        job_id=uuid4(),
        job_type="prepare",
        input_ref=json.dumps({"not": "a manifest"}),
        attempts=1,
        max_attempts=3,
    )

    with pytest.raises(AnalyzeInputError):
        handler(job, lambda: None)


def test_a_discovered_target_keys_on_the_package_version() -> None:
    package = PackageRef(ecosystem=Ecosystem.PYPI, name="fixture", version="2.0.0")
    target = DiscoveredTarget(
        ecosystem=package.ecosystem,
        name=package.name,
        version=package.version or "",
        source_event_id="pypi:fixture:2.0.0",
    )

    assert target.idempotency_key == "fetch:pypi:fixture:2.0.0"
    assert target.source_position is None


@dataclass
class _DastStage:
    outcome: StageOutcome
    error: str | None = None


@dataclass
class _ReportStub:
    """Only what the DAST-plane check reads out of a report."""

    dast_signals: _DastStage


def _handler(tmp_path: Path, *, limit: int = 3) -> AnalyzeHandler:
    return AnalyzeHandler(
        prepared_root=tmp_path / "prepared",
        reports_root=tmp_path / "reports",
        store=object(),  # type: ignore[arg-type]
        dast_failure_limit=limit,
    )


def test_a_run_of_failed_dast_stages_stops_the_worker(tmp_path: Path) -> None:
    """A stopped sandbox must not turn into a queue of verdicts it never informed.

    The orchestrator records a failed DAST stage and carries on to the model, so
    without this the queue drains at full speed and every one of those reports is
    marked done with no observation behind it.
    """

    handler = _handler(tmp_path, limit=3)
    failed = _ReportStub(_DastStage(StageOutcome.FAILED, "ssh: connect to host ... refused"))

    handler._check_dast_plane(failed)  # type: ignore[arg-type]
    handler._check_dast_plane(failed)  # type: ignore[arg-type]
    with pytest.raises(DastPlaneUnavailable, match="consecutive"):
        handler._check_dast_plane(failed)  # type: ignore[arg-type]


def test_scattered_dast_failures_are_not_a_dead_plane(tmp_path: Path) -> None:
    """Individual failures are normal. A run of them is not."""

    handler = _handler(tmp_path, limit=3)
    failed = _ReportStub(_DastStage(StageOutcome.FAILED, "package metadata is broken"))
    observed = _ReportStub(_DastStage(StageOutcome.PARTIAL))

    for _ in range(10):
        handler._check_dast_plane(failed)  # type: ignore[arg-type]
        handler._check_dast_plane(observed)  # type: ignore[arg-type]


def test_a_skipped_dast_stage_neither_counts_nor_clears(tmp_path: Path) -> None:
    """Skipped means never attempted, so it says nothing about the sandbox."""

    handler = _handler(tmp_path, limit=2)
    failed = _ReportStub(_DastStage(StageOutcome.FAILED, "unreachable"))
    skipped = _ReportStub(_DastStage(StageOutcome.SKIPPED))

    handler._check_dast_plane(failed)  # type: ignore[arg-type]
    handler._check_dast_plane(skipped)  # type: ignore[arg-type]
    with pytest.raises(DastPlaneUnavailable):
        handler._check_dast_plane(failed)  # type: ignore[arg-type]


def test_an_unsupported_dast_stage_neither_counts_nor_clears(tmp_path: Path) -> None:
    """A Windows-only PyPI artifact with that runtime off is UNSUPPORTED without a VM call.

    It is no evidence the sandbox answered, so it must not clear a run of failures
    either -- the same as SKIPPED.
    """

    handler = _handler(tmp_path, limit=2)
    failed = _ReportStub(_DastStage(StageOutcome.FAILED, "unreachable"))
    unsupported = _ReportStub(_DastStage(StageOutcome.UNSUPPORTED, "windows runtime disabled"))

    for _ in range(5):
        handler._check_dast_plane(unsupported)  # type: ignore[arg-type]
    handler._check_dast_plane(failed)  # type: ignore[arg-type]
    handler._check_dast_plane(unsupported)  # type: ignore[arg-type]
    with pytest.raises(DastPlaneUnavailable):
        handler._check_dast_plane(failed)  # type: ignore[arg-type]


def test_the_check_can_be_turned_off(tmp_path: Path) -> None:
    handler = _handler(tmp_path, limit=0)
    failed = _ReportStub(_DastStage(StageOutcome.FAILED, "unreachable"))

    for _ in range(20):
        handler._check_dast_plane(failed)  # type: ignore[arg-type]


def _manifest(ecosystem: Ecosystem) -> ArtifactManifest:
    return ArtifactManifest(
        source_event_id=f"{ecosystem.value}:fixture:1.0.0",
        package=PackageRef(ecosystem=ecosystem, name="fixture", version="1.0.0"),
        filename="fixture-1.0.0.tgz",
        distribution_type="sdist",
        download_url="https://example.invalid/fixture-1.0.0.tgz",
    )


def _plane(tmp_path: Path, *, max_runs: int = 5) -> DastPlane:
    """A plane with both profiles present and fake executors.

    The profile contents do not matter here -- the safety check runs inside the DAST
    stage, which these tests never reach. What is being checked is which executor and
    which approved-executor set the handler picks, because the worker had no such
    choice at all and therefore ran no DAST.
    """

    profile = DastSafetyProfile(executor_name="unset", isolation_runtime="gvisor")
    runtime_root = tmp_path / "runtime"
    runtime_root.mkdir(parents=True, exist_ok=True)
    # Under the temporary directory, not a repository-relative path: `_per_artifact`
    # creates the per-analysis directory now, and a relative fixture root would make
    # these tests write into the working tree. Still with a `data` element, which
    # `DastRuntimeConfig` requires of any work root.
    return DastPlane(
        runtime_root=runtime_root,
        work_root=tmp_path / "data" / "plane-work",
        profiles={
            NPM_EXECUTOR_NAME: dataclasses.replace(profile, executor_name=NPM_EXECUTOR_NAME),
            PYPI_EXECUTOR_NAME: dataclasses.replace(profile, executor_name=PYPI_EXECUTOR_NAME),
        },
        max_runs=max_runs,
        npm_executor=_NamedExecutor("npm-executor"),
        pypi_executor=_NamedExecutor("pypi-executor"),
    )


@dataclass
class _NamedExecutor:
    """Stands in for an executor; the handler only has to hand back the right one."""

    label: str

    @property
    def name(self) -> str:
        return self.label

    def execute(self, value: Any, config: Any) -> Any:
        raise AssertionError("these tests never reach the DAST stage")


def test_the_worker_picks_the_executor_for_the_package_it_was_handed(tmp_path: Path) -> None:
    """One config for every ecosystem would amount to none.

    npm and PyPI need different executors and different approved-executor sets, and the
    queue -- not the caller -- decides which arrives next. Without the choice the worker
    would run no sandbox at all.
    """

    handler = AnalyzeHandler(
        prepared_root=tmp_path / "prepared",
        reports_root=tmp_path / "reports",
        store=object(),  # type: ignore[arg-type]
        dast_plane=_plane(tmp_path),
    )

    npm_config, npm_executor = handler._dast_for(_manifest(Ecosystem.NPM))
    pypi_config, pypi_executor = handler._dast_for(_manifest(Ecosystem.PYPI))

    assert npm_config is not None and pypi_config is not None
    assert npm_config.approved_executors == frozenset({NPM_EXECUTOR_NAME})
    assert pypi_config.approved_executors == frozenset({PYPI_EXECUTOR_NAME})
    assert npm_executor is not None and npm_executor.name == "npm-executor"
    assert pypi_executor is not None and pypi_executor.name == "pypi-executor"


def test_the_sandbox_work_directory_is_created_not_only_named(tmp_path: Path) -> None:
    """A PyPI wheel has no source tree to repack, so it stages the artifact bytes through
    `storage.stage_artifact_reference`, which resolves the work root with `strict=True`
    and refuses a root that is not there. If nothing creates it, wheels record no
    observation at all. The sdist path only worked because the tarball builder creates its own
    parent.
    """

    plane = _plane(tmp_path)
    handler = AnalyzeHandler(
        prepared_root=tmp_path / "prepared",
        reports_root=tmp_path / "reports",
        store=object(),  # type: ignore[arg-type]
        dast_plane=plane,
    )
    manifest = _manifest(Ecosystem.PYPI)

    config, _ = handler._dast_for(manifest)

    assert config is not None and config.work_root is not None
    assert config.work_root.is_dir()
    # Idempotent: a second analysis of the same artifact must not fail on an existing one.
    again, _ = handler._dast_for(manifest)
    assert again is not None and again.work_root == config.work_root


def test_each_analysis_gets_its_own_sandbox_work_directory(tmp_path: Path) -> None:
    """Retention deletes a run's files by the verdict, so they must be findable by artifact."""

    plane = _plane(tmp_path)
    handler = AnalyzeHandler(
        prepared_root=tmp_path / "prepared",
        reports_root=tmp_path / "reports",
        store=object(),  # type: ignore[arg-type]
        dast_plane=plane,
    )
    first, second = _manifest(Ecosystem.NPM), _manifest(Ecosystem.NPM)

    config_a, _ = handler._dast_for(first)
    config_b, _ = handler._dast_for(second)

    assert config_a is not None and config_b is not None
    shared, _ = plane.for_ecosystem(Ecosystem.NPM)
    assert shared is not None and shared.work_root is not None
    assert config_a.work_root == shared.work_root / str(first.artifact_id)
    assert config_b.work_root == shared.work_root / str(second.artifact_id)


def test_an_exhausted_run_budget_stops_the_queue_instead_of_dropping_dast(
    tmp_path: Path,
) -> None:
    """Continuing without the sandbox would produce verdicts nothing observed.

    The safety profile refuses a run past the approved count, so a worker that kept
    claiming work would record model-only verdicts that look like every other verdict.
    Stopping is what makes renewing the budget a person's decision.
    """

    plane = _plane(tmp_path, max_runs=1)
    handler = AnalyzeHandler(
        prepared_root=tmp_path / "prepared",
        reports_root=tmp_path / "reports",
        store=object(),  # type: ignore[arg-type]
        dast_plane=plane,
    )

    handler._dast_for(_manifest(Ecosystem.NPM))
    plane.note_outcome("hyena-dast-npm", StageOutcome.SUCCEEDED)

    with pytest.raises(DastBudgetSpent, match="approved DAST run"):
        handler._dast_for(_manifest(Ecosystem.NPM))


def test_a_stage_that_never_reached_the_vm_does_not_spend_the_budget(tmp_path: Path) -> None:
    """``multipass-*`` producers appear on UNSUPPORTED returns that ran nothing."""

    plane = _plane(tmp_path, max_runs=2)

    plane.note_outcome(NPM_EXECUTOR_NAME, StageOutcome.FAILED)
    plane.note_outcome("hyena-dast-pypi", StageOutcome.SKIPPED)

    assert plane.runs_spent == 0
    assert plane.runs_left == 2


def test_without_a_plane_the_worker_analyses_statically(tmp_path: Path) -> None:
    """Static-only is a legitimate worker. It must not silently look like a DAST one."""

    handler = AnalyzeHandler(
        prepared_root=tmp_path / "prepared",
        reports_root=tmp_path / "reports",
        store=object(),  # type: ignore[arg-type]
    )

    assert handler._dast_for(_manifest(Ecosystem.NPM)) == (None, None)


def test_the_preparer_adopts_a_carried_extraction(tmp_path: Path, monkeypatch) -> None:
    """A dataset's password-protected archive cannot be unpacked here, so the tree is adopted.

    The handler must not silently fall back to preparing: preparing those bytes fails on
    the encryption, and a queue full of "cannot open" hides the configuration mistake.
    """

    adopted: dict[str, object] = {}

    def fake_adopt(manifest, extracted_root, *, store, data_root, expected_files):  # type: ignore[no-untyped-def]
        adopted.update({"root": extracted_root, "data_root": data_root, "expected": expected_files})
        return "adopted"

    def fake_prepare(*_: object, **__: object) -> str:
        raise AssertionError("an adopted artifact must not go through the preparer")

    monkeypatch.setattr("hyena_worker.analyze.adopt_extracted_artifact", fake_adopt)
    monkeypatch.setattr("hyena_worker.analyze.prepare_artifact", fake_prepare)

    handler = AnalyzeHandler(
        prepared_root=tmp_path / "data" / "prepared",
        reports_root=tmp_path / "data" / "reports",
        store=object(),  # type: ignore[arg-type]
        data_root=tmp_path / "data",
    )
    manifest = SimpleNamespace(
        package=SimpleNamespace(name="left-pad"),
        metadata={
            "adopted_extraction": {
                "root": str(tmp_path / "data" / "extracted" / "npm_left-pad_1.0.0"),
                "inventory": {"pkg/index.js": 3},
            }
        },
    )

    assert handler._prepare(manifest, tmp_path / "data" / "prepared") == "adopted"  # type: ignore[arg-type]
    assert adopted["root"] == tmp_path / "data" / "extracted" / "npm_left-pad_1.0.0"
    assert adopted["data_root"] == tmp_path / "data"
    assert adopted["expected"] == {"pkg/index.js": 3}


def test_an_ordinary_artifact_still_goes_through_the_preparer(tmp_path: Path, monkeypatch) -> None:
    def fake_prepare(manifest, prepared_root, *, store):  # type: ignore[no-untyped-def]
        return "prepared"

    monkeypatch.setattr("hyena_worker.analyze.prepare_artifact", fake_prepare)
    handler = AnalyzeHandler(
        prepared_root=tmp_path / "data" / "prepared",
        reports_root=tmp_path / "data" / "reports",
        store=object(),  # type: ignore[arg-type]
    )
    manifest = SimpleNamespace(package=SimpleNamespace(name="left-pad"), metadata={})

    assert handler._prepare(manifest, tmp_path / "data" / "prepared") == "prepared"  # type: ignore[arg-type]


def test_adopting_without_a_data_root_is_refused(tmp_path: Path) -> None:
    handler = AnalyzeHandler(
        prepared_root=tmp_path / "data" / "prepared",
        reports_root=tmp_path / "data" / "reports",
        store=object(),  # type: ignore[arg-type]
    )
    manifest = SimpleNamespace(
        package=SimpleNamespace(name="left-pad"),
        metadata={"adopted_extraction": {"root": str(tmp_path), "inventory": {"a": 1}}},
    )

    with pytest.raises(AnalyzeInputError, match="data_root"):
        handler._prepare(manifest, tmp_path / "data" / "prepared")  # type: ignore[arg-type]


def test_with_an_llm_executor_the_model_call_is_handed_off(tmp_path: Path, monkeypatch) -> None:
    """The sandbox half runs on the loop thread; the model half does not.

    What comes back is a future for a finaliser, and the finaliser -- run by the loop on
    its own thread -- is what writes the report.
    """

    from concurrent.futures import Future, ThreadPoolExecutor

    from hyena_worker.analyze import AnalyzeHandler as Handler

    calls: list[str] = []

    def fake_start(manifest, prepared_root, **_: object):  # type: ignore[no-untyped-def]
        calls.append("start")
        return "in-progress"

    report = SimpleNamespace(
        report_id="r-1",
        dast_signals=SimpleNamespace(
            outcome=StageOutcome.SUCCEEDED, producer=SimpleNamespace(name="npm")
        ),
    )

    def fake_finish(in_progress):  # type: ignore[no-untyped-def]
        calls.append(f"finish {in_progress}")
        return report

    written: list[object] = []
    monkeypatch.setattr("hyena_worker.analyze.start_analysis", fake_start)
    monkeypatch.setattr("hyena_worker.analyze.finish_analysis", fake_finish)
    monkeypatch.setattr(
        "hyena_worker.analyze._parse",
        lambda ref: SimpleNamespace(
            package=SimpleNamespace(ecosystem="npm", name="left-pad", version="1.0.0"), metadata={}
        ),
    )
    monkeypatch.setattr(
        Handler, "_write", lambda self, value: written.append(value) or tmp_path / "r-1.json"
    )

    with ThreadPoolExecutor(max_workers=1) as pool:
        handler = Handler(
            prepared_root=tmp_path / "data" / "prepared",
            reports_root=tmp_path / "data" / "reports",
            store=object(),  # type: ignore[arg-type]
            llm_executor=pool,
        )
        job = ClaimedJob(
            job_id=uuid4(), job_type="prepare", input_ref="{}", attempts=1, max_attempts=3
        )
        outcome = handler(job, lambda: None)

        assert isinstance(outcome, Future)
        finalise = outcome.result(timeout=5)
        assert written == []  # nothing written until the loop runs the finaliser
        assert finalise() == str(tmp_path / "r-1.json")

    assert calls == ["start", "finish in-progress"]
    assert written == [report]


def test_a_context_overflow_in_the_handed_off_model_call_is_permanent(
    tmp_path: Path, monkeypatch
) -> None:
    from concurrent.futures import ThreadPoolExecutor

    from hyena_llm import LocalLlmContextOverflowError
    from hyena_worker.loop import PermanentJobFailure

    monkeypatch.setattr("hyena_worker.analyze.start_analysis", lambda *a, **k: "in-progress")

    def overflow(in_progress):  # type: ignore[no-untyped-def]
        raise LocalLlmContextOverflowError("maximum context length")

    monkeypatch.setattr("hyena_worker.analyze.finish_analysis", overflow)
    monkeypatch.setattr(
        "hyena_worker.analyze._parse",
        lambda ref: SimpleNamespace(
            package=SimpleNamespace(ecosystem="npm", name="big", version="1.0.0"), metadata={}
        ),
    )

    with ThreadPoolExecutor(max_workers=1) as pool:
        handler = AnalyzeHandler(
            prepared_root=tmp_path / "data" / "prepared",
            reports_root=tmp_path / "data" / "reports",
            store=object(),  # type: ignore[arg-type]
            llm_executor=pool,
        )
        job = ClaimedJob(
            job_id=uuid4(), job_type="prepare", input_ref="{}", attempts=1, max_attempts=3
        )
        outcome = handler(job, lambda: None)

        with pytest.raises(PermanentJobFailure, match="does not fit"):
            outcome.result(timeout=5)  # type: ignore[union-attr]


def test_an_unreachable_model_server_postpones_the_job(tmp_path: Path, monkeypatch) -> None:
    """Analyses must not spend their attempts on a model server that is not there."""

    from concurrent.futures import ThreadPoolExecutor

    from hyena_llm import LocalLlmUnavailableError
    from hyena_worker.analyze import LlmUnavailable

    monkeypatch.setattr("hyena_worker.analyze.start_analysis", lambda *a, **k: "in-progress")

    def unavailable(in_progress):  # type: ignore[no-untyped-def]
        raise LocalLlmUnavailableError("local LLM is unavailable (HTTP 404)")

    monkeypatch.setattr("hyena_worker.analyze.finish_analysis", unavailable)
    monkeypatch.setattr(
        "hyena_worker.analyze._parse",
        lambda ref: SimpleNamespace(
            package=SimpleNamespace(ecosystem="npm", name="pkg", version="1.0.0"), metadata={}
        ),
    )

    with ThreadPoolExecutor(max_workers=1) as pool:
        handler = AnalyzeHandler(
            prepared_root=tmp_path / "data" / "prepared",
            reports_root=tmp_path / "data" / "reports",
            store=object(),  # type: ignore[arg-type]
            llm_executor=pool,
        )
        job = ClaimedJob(
            job_id=uuid4(), job_type="prepare", input_ref="{}", attempts=1, max_attempts=3
        )
        outcome = handler(job, lambda: None)

        with pytest.raises(LlmUnavailable) as raised:
            outcome.result(timeout=5)  # type: ignore[union-attr]
    assert raised.value.delay_seconds > 0
    assert not (tmp_path / "data" / "reports").exists()


@pytest.mark.parametrize(
    "refusal",
    [
        "duplicate archive path: 'package/index.js' (different content)",
        "unsafe archive path: '../../.bashrc'",
    ],
)
def test_an_archive_built_to_hide_something_reaches_the_review_queue(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, refusal: str
) -> None:
    """An insufficient-evidence record never enters the review queue, so no
    refusal would be looked at. A repeat with different bytes or a path that climbs out of
    the package is how an archive hides a file from a scanner; it is labelled suspicious,
    under the verified floor, so a person opens it.
    """

    handler = AnalyzeHandler(
        prepared_root=tmp_path / "prepared",
        reports_root=tmp_path / "reports",
        store=object(),  # type: ignore[arg-type]
    )

    def refuse(*_args: Any, **_kwargs: Any):
        raise ArchiveRejected(refusal)

    monkeypatch.setattr("hyena_worker.analyze.prepare_artifact", refuse)
    with pytest.raises(PermanentJobFailure, match="ArchiveRejected"):
        handler._prepare(_manifest(Ecosystem.NPM), tmp_path / "prepared")

    (written,) = (tmp_path / "reports").glob("*.json")
    report = AnalysisReport.model_validate_json(written.read_text(encoding="utf-8"))
    assert report.final_verdict.label is VerdictLabel.SUSPICIOUS
    assert 0 < report.final_verdict.risk_score < 0.9
    assert not report.adjudication_records
    assert "queued for a person" in report.final_verdict.rationale


def test_a_refused_archive_still_leaves_a_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A refusal used to leave nothing but a job row.

    No report file meant the package appeared in no dashboard list, no aggregate and no
    review queue, so refusals went unseen.
    """

    handler = AnalyzeHandler(
        prepared_root=tmp_path / "prepared",
        reports_root=tmp_path / "reports",
        store=object(),  # type: ignore[arg-type]
    )
    manifest = _manifest(Ecosystem.NPM)

    def refuse(*_args: Any, **_kwargs: Any):
        raise ArchiveRejected("archive entry exceeds maximum file size")

    monkeypatch.setattr("hyena_worker.analyze.prepare_artifact", refuse)

    # The job still fails permanently: the same bytes would be refused again.
    with pytest.raises(PermanentJobFailure, match="ArchiveRejected"):
        handler._prepare(manifest, tmp_path / "prepared")

    written = list((tmp_path / "reports").glob("*.json"))
    assert len(written) == 1, "a refusal has to leave a report behind"
    report = AnalysisReport.model_validate_json(written[0].read_text(encoding="utf-8"))

    assert report.artifact.artifact_id == manifest.artifact_id
    # Visible, and not a judgement: nothing was examined.
    assert report.final_verdict.label is VerdictLabel.INSUFFICIENT_EVIDENCE
    assert report.final_verdict.risk_score == 0.0
    assert not report.adjudication_records
    # `critical` so it sorts to the top of a queue ordered by severity, and the reason
    # is a value rather than only prose so aggregates can group on it.
    (signal,) = report.sast_signals.signals
    assert signal.severity is SignalSeverity.CRITICAL
    assert signal.payload["refusal"] == "archive_rejected"
    assert signal.payload["stage"] == "prepare"
    assert "maximum file size" in signal.payload["detail"]
    # The stages that never ran say so, rather than reading as run-and-empty.
    assert report.sast_signals.outcome is StageOutcome.FAILED
    assert report.dast_signals.outcome is StageOutcome.SKIPPED
    assert report.limitations
    assert "prepare" in report.errors


def test_a_refused_download_is_recorded_as_an_artifact_row_and_a_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A refused download used to leave nothing but the job row.

    No artifact row and no report meant the package appeared in no dashboard list, no
    aggregate and no review queue.
    """

    recorded: list[Any] = []

    class _Sessions:
        def __call__(self):
            return self

        def __enter__(self):
            return self

        def __exit__(self, *_exc: object) -> bool:
            return False

        def begin(self):
            return self

    monkeypatch.setattr(
        "hyena_worker.collect.record_artifact",
        lambda _session, manifest: recorded.append(manifest),
    )

    reports_root = tmp_path / "reports"
    handler = CollectHandler(
        sessions=_Sessions(),  # type: ignore[arg-type]
        store=object(),  # type: ignore[arg-type]
        resolver=lambda package: ResolvedArtifact(
            filename="huge-1.0.0.tgz",
            media_type="application/gzip",
            download_url="https://registry.npmjs.invalid/huge-1.0.0.tgz",
        ),
        address_resolver=object(),  # type: ignore[arg-type]
        transport=object(),  # type: ignore[arg-type]
        reports_root=reports_root,
    )

    def refuse(*_args: Any, **_kwargs: Any):
        raise ArtifactTooLarge("artifact Content-Length exceeds the download limit")

    monkeypatch.setattr("hyena_worker.collect.fetch_artifact", refuse)
    job = SimpleNamespace(
        input_ref=json.dumps(
            {
                "ecosystem": "npm",
                "name": "huge",
                "version": "1.0.0",
                "source_event_id": "npm:huge:1.0.0",
            }
        )
    )

    # The job still fails permanently: the same metadata refuses the same way.
    with pytest.raises(PermanentJobFailure, match="collection refused"):
        handler(job, lambda: None)  # type: ignore[arg-type]

    # The database's own answer: over the limit, not a generic fetch failure.
    (manifest,) = recorded
    assert manifest.status is ArtifactStatus.OVERSIZE
    assert manifest.sha256 is None and manifest.artifact_reference is None

    written = list(reports_root.glob("*.json"))
    assert len(written) == 1
    report = AnalysisReport.model_validate_json(written[0].read_text(encoding="utf-8"))
    assert report.final_verdict.label is VerdictLabel.INSUFFICIENT_EVIDENCE
    assert not report.adjudication_records
    (signal,) = report.sast_signals.signals
    assert signal.severity is SignalSeverity.CRITICAL
    assert signal.payload == {
        "stage": "collect",
        "refusal": "oversize",
        "detail": "artifact Content-Length exceeds the download limit",
    }


def test_a_refusal_that_is_not_about_size_is_a_fetch_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Hosts, redirects and media types are a different fact from being too large, and
    the status is picked by the exception class rather than by matching a message.
    """

    recorded: list[Any] = []

    class _Sessions:
        def __call__(self):
            return self

        def __enter__(self):
            return self

        def __exit__(self, *_exc: object) -> bool:
            return False

        def begin(self):
            return self

    monkeypatch.setattr(
        "hyena_worker.collect.record_artifact",
        lambda _session, manifest: recorded.append(manifest),
    )
    monkeypatch.setattr(
        "hyena_worker.collect.fetch_artifact",
        lambda *_a, **_k: (_ for _ in ()).throw(
            CollectorSafetyError("artifact media type is not allowed: 'text/html'")
        ),
    )
    handler = CollectHandler(
        sessions=_Sessions(),  # type: ignore[arg-type]
        store=object(),  # type: ignore[arg-type]
        resolver=lambda package: ResolvedArtifact(
            filename="page-1.0.0.tgz",
            media_type="text/html",
            download_url="https://registry.npmjs.invalid/page-1.0.0.tgz",
        ),
        address_resolver=object(),  # type: ignore[arg-type]
        transport=object(),  # type: ignore[arg-type]
        reports_root=tmp_path / "reports",
    )
    job = SimpleNamespace(
        input_ref=json.dumps(
            {
                "ecosystem": "npm",
                "name": "page",
                "version": "1.0.0",
                "source_event_id": "npm:page:1.0.0",
            }
        )
    )

    with pytest.raises(PermanentJobFailure):
        handler(job, lambda: None)  # type: ignore[arg-type]

    (manifest,) = recorded
    assert manifest.status is ArtifactStatus.FETCH_FAILED
    (written,) = list((tmp_path / "reports").glob("*.json"))
    report = AnalysisReport.model_validate_json(written.read_text(encoding="utf-8"))
    assert report.sast_signals.signals[0].payload["refusal"] == "fetch_refused"


def test_without_a_reports_directory_the_row_is_still_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The collect role has never required a reports directory; a deployment without one
    keeps the refusal in the artifact row and the job row.
    """

    recorded: list[Any] = []

    class _Sessions:
        def __call__(self):
            return self

        def __enter__(self):
            return self

        def __exit__(self, *_exc: object) -> bool:
            return False

        def begin(self):
            return self

    monkeypatch.setattr(
        "hyena_worker.collect.record_artifact",
        lambda _session, manifest: recorded.append(manifest),
    )
    monkeypatch.setattr(
        "hyena_worker.collect.fetch_artifact",
        lambda *_a, **_k: (_ for _ in ()).throw(ArtifactTooLarge("too large")),
    )
    handler = CollectHandler(
        sessions=_Sessions(),  # type: ignore[arg-type]
        store=object(),  # type: ignore[arg-type]
        resolver=lambda package: ResolvedArtifact(
            filename="x-1.0.0.tgz",
            media_type="application/gzip",
            download_url="https://registry.npmjs.invalid/x-1.0.0.tgz",
        ),
        address_resolver=object(),  # type: ignore[arg-type]
        transport=object(),  # type: ignore[arg-type]
    )
    job = SimpleNamespace(
        input_ref=json.dumps(
            {
                "ecosystem": "npm",
                "name": "x",
                "version": "1.0.0",
                "source_event_id": "npm:x:1.0.0",
            }
        )
    )

    with pytest.raises(PermanentJobFailure):
        handler(job, lambda: None)  # type: ignore[arg-type]

    assert len(recorded) == 1


def _sast_failure(error: str):
    from hyena_contracts import ProducerInfo, SignalBundle, StageOutcome
    from hyena_orchestrator import SastFailed

    return SastFailed(
        SignalBundle(
            artifact_id=uuid4(),
            producer=ProducerInfo(name="hyena-sast", version="test"),
            outcome=StageOutcome.FAILED,
            error=error,
        )
    )


@pytest.mark.parametrize("overlap", [False, True])
def test_a_package_with_no_manifest_is_refused_with_a_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, overlap: bool
) -> None:
    """A tarball with no package.json anywhere: SAST fails, the model input refuses the bundle, and
    the job would spend its attempts and be dead-lettered with no report."""

    from concurrent.futures import ThreadPoolExecutor

    failure = _sast_failure("package.json not found under /workspace/data/prepared/x/extracted")

    def fail(*_args: Any, **_kwargs: Any):
        raise failure

    monkeypatch.setattr("hyena_worker.analyze.start_analysis", fail)
    monkeypatch.setattr("hyena_worker.analyze.analyze_artifact", fail)
    manifest = _manifest(Ecosystem.NPM)
    monkeypatch.setattr("hyena_worker.analyze._parse", lambda ref: manifest)
    with ThreadPoolExecutor(max_workers=1) as pool:
        handler = AnalyzeHandler(
            prepared_root=tmp_path / "prepared",
            reports_root=tmp_path / "reports",
            store=object(),  # type: ignore[arg-type]
            llm_executor=pool if overlap else None,
        )
        job = ClaimedJob(
            job_id=uuid4(), job_type="prepare", input_ref="{}", attempts=1, max_attempts=3
        )
        with pytest.raises(PermanentJobFailure, match="SastFailed"):
            handler(job, lambda: None)

    (written,) = (tmp_path / "reports").glob("*.json")
    report = AnalysisReport.model_validate_json(written.read_text(encoding="utf-8"))
    (signal,) = report.sast_signals.signals
    assert signal.payload["stage"] == "sast"
    assert signal.payload["refusal"] == "no_package_manifest"
    # Where this deployment unpacked the archive stays out of the record.
    assert "/workspace" not in signal.payload["detail"]
    assert report.final_verdict.label is VerdictLabel.INSUFFICIENT_EVIDENCE


def test_another_sast_failure_keeps_its_retries_and_is_recorded_on_the_last(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from hyena_orchestrator import SastFailed

    failure = _sast_failure("cannot read package.json: [Errno 5] Input/output error")

    def fail(*_args: Any, **_kwargs: Any):
        raise failure

    monkeypatch.setattr("hyena_worker.analyze.analyze_artifact", fail)
    monkeypatch.setattr("hyena_worker.analyze._parse", lambda ref: _manifest(Ecosystem.NPM))
    handler = AnalyzeHandler(
        prepared_root=tmp_path / "prepared",
        reports_root=tmp_path / "reports",
        store=object(),  # type: ignore[arg-type]
    )

    first = ClaimedJob(
        job_id=uuid4(), job_type="prepare", input_ref="{}", attempts=1, max_attempts=3
    )
    with pytest.raises(SastFailed):
        handler(first, lambda: None)
    assert not (tmp_path / "reports").exists()

    last = ClaimedJob(
        job_id=uuid4(), job_type="prepare", input_ref="{}", attempts=3, max_attempts=3
    )
    with pytest.raises(PermanentJobFailure, match="SastFailed"):
        handler(last, lambda: None)
    (written,) = (tmp_path / "reports").glob("*.json")
    report = AnalysisReport.model_validate_json(written.read_text(encoding="utf-8"))
    assert report.sast_signals.signals[0].payload["refusal"] == "sast_failed"
